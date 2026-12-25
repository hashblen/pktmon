use std::{
    alloc::Layout,
    ffi::{OsString, c_void},
    os::windows::ffi::OsStringExt,
    ptr::slice_from_raw_parts,
    sync::{
        Arc,
        atomic::{AtomicU32, AtomicU64, Ordering},
        mpsc,
    },
    time::Duration,
};

use c_api::{PacketMonitorDataSourceList, PacketMonitorPacketType};
use log::{debug, error, info, trace, warn};
use windows::w;

use crate::{
    CaptureBackend, Packet, PacketPayload, filter::PktMonFilter, util::install_shutdown_hook,
};

mod c_api;
mod c_filter;
mod patch;

pub use patch::PATCHED_MAX_TRUNCATION_SIZE;

/// Win32 `ERROR_INSUFFICIENT_BUFFER`. Reported by the stream for a packet that
/// doesn't fit its buffer, which drops the packet.
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

/// The largest [`RealTimeOptions::truncation_size`] that works.
///
/// The stream holds at most 9000 bytes per packet, its 64 bytes of metadata
/// included. A packet truncated to more than this doesn't fit, and the stream
/// drops it whole instead of passing it on truncated. Above 9000 the driver
/// ignores the setting and truncates to 128 bytes.
pub const MAX_TRUNCATION_SIZE: u16 = 8936;

/// How the real-time stream is set up.
///
/// Packets larger than the truncation size come through cut short. That only
/// happens past the MTU, when the NIC merges what it received into one larger
/// frame: TCP with receive segment coalescing (RSC), UDP with receive offload
/// (URO), or traffic from a VM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RealTimeOptions {
    /// Passed as `BufferSizeMultiplier`. The buffer size the driver reports has
    /// been seen to stay the same whatever this is.
    pub buffer_size_multiplier: u16,
    /// Passed as `TruncationSize`: how much of each packet to keep, up to
    /// [`MAX_TRUNCATION_SIZE`], or [`PATCHED_MAX_TRUNCATION_SIZE`] with
    /// `lift_size_limits`.
    pub truncation_size: u16,
    /// Patch this process's copy of `PktMonApi.dll` so that the stream takes
    /// packets of up to [`PATCHED_MAX_TRUNCATION_SIZE`]. The limits are in the
    /// DLL rather than the driver. Only applied where the DLL's code is as
    /// expected; [`CaptureStats::size_limits_lifted`] says whether it was. If it
    /// wasn't, `truncation_size` is capped to [`MAX_TRUNCATION_SIZE`].
    ///
    /// The first capture to lift them must not be created while another one exists:
    /// the DLL's code can't run for a moment while it's being patched.
    pub lift_size_limits: bool,
}

impl Default for RealTimeOptions {
    fn default() -> Self {
        Self {
            buffer_size_multiplier: 10,
            truncation_size: MAX_TRUNCATION_SIZE,
            lift_size_limits: false,
        }
    }
}

/// What the real-time stream reported so far.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CaptureStats {
    /// The buffer size the driver settled on, once the stream started.
    pub buffer_size: Option<u32>,
    /// The truncation size the driver settled on, once the stream started.
    pub truncation_size: Option<u16>,
    /// Packets dropped because they didn't fit the stream's buffer, which only
    /// happens with a truncation size above [`MAX_TRUNCATION_SIZE`].
    pub oversized: u64,
    /// The largest packet length reported for one of those drops.
    pub largest_oversized: u64,
    /// Other stream warnings and errors.
    pub other_warnings: u64,
    /// Packets the driver couldn't write to the stream, as it last reported.
    pub missed_write: u32,
    /// Packets the stream wasn't read fast enough for, as it last reported.
    pub missed_read: u32,
    /// Legacy backend: events the ETW session lost.
    pub events_lost: u32,
    /// Legacy backend: real-time buffers the ETW session lost.
    pub buffers_lost: u32,
    /// Whether `PktMonApi.dll`'s size limits were lifted for this capture.
    pub size_limits_lifted: bool,
}

#[derive(Debug, Default)]
pub(crate) struct StreamStats {
    size_limits_lifted: std::sync::atomic::AtomicBool,
    started: AtomicU64,
    buffer_size: AtomicU32,
    truncation_size: AtomicU32,
    oversized: AtomicU64,
    largest_oversized: AtomicU64,
    other_warnings: AtomicU64,
    missed_write: AtomicU32,
    missed_read: AtomicU32,
}

impl StreamStats {
    fn snapshot(&self) -> CaptureStats {
        let started = self.started.load(Ordering::Relaxed) > 0;
        CaptureStats {
            buffer_size: started.then(|| self.buffer_size.load(Ordering::Relaxed)),
            truncation_size: started.then(|| self.truncation_size.load(Ordering::Relaxed) as u16),
            oversized: self.oversized.load(Ordering::Relaxed),
            largest_oversized: self.largest_oversized.load(Ordering::Relaxed),
            other_warnings: self.other_warnings.load(Ordering::Relaxed),
            missed_write: self.missed_write.load(Ordering::Relaxed),
            missed_read: self.missed_read.load(Ordering::Relaxed),
            size_limits_lifted: self.size_limits_lifted.load(Ordering::Relaxed),
            ..Default::default()
        }
    }
}

/// Raise a counter the driver reports as a running total, saying by how much
/// it went up. It is only worth a log line when it changes.
fn raise_total(total: &AtomicU32, value: u32) -> Option<u32> {
    let previous = total.fetch_max(value, Ordering::Relaxed);
    (value > previous).then(|| value - previous)
}

#[derive(Debug)]
struct MonitorContext {
    sender: mpsc::Sender<Packet>,
    stats: Arc<StreamStats>,

    #[cfg(feature = "tokio")]
    notify: Option<std::sync::Weak<tokio::sync::Notify>>,
}

type UserContext = *mut MonitorContext;

#[derive(Debug)]
pub struct RealTimeBackend {
    api: c_api::PacketMonitorApi,

    handle: c_api::PacketMonitorHandle,
    session: c_api::PacketMonitorSession,
    stream: c_api::PacketMonitorRealTimeStream,

    receiver: mpsc::Receiver<Packet>,
    stats: Arc<StreamStats>,

    #[allow(dead_code)]
    context: Box<MonitorContext>,

    #[cfg(feature = "tokio")]
    notify: Option<std::sync::Arc<tokio::sync::Notify>>,

    loaded: bool,
}

extern "stdcall" fn event_callback(
    context: *mut c_void,
    event_info: *const c_api::PacketMonitorStreamEventInfo,
    event_kind: c_api::PacketMonitorStreamEventKind,
) {
    let context = unsafe { &*(context as UserContext) };
    let stats = &context.stats;

    match event_kind {
        c_api::PacketMonitorStreamEventKind::PacketMonitorStreamEventStarted => {
            let info = unsafe { &(*event_info).stream_start_info };
            stats
                .buffer_size
                .store(info.packet_buffer_size_in_bytes, Ordering::Relaxed);
            stats
                .truncation_size
                .store(info.truncation_size as u32, Ordering::Relaxed);
            stats.started.fetch_add(1, Ordering::Relaxed);
            info!(
                "Packet monitor stream started with buffer size {} and truncation size {}",
                info.packet_buffer_size_in_bytes, info.truncation_size
            );
        }
        c_api::PacketMonitorStreamEventKind::PacketMonitorStreamEventStopped => {
            let info = unsafe { &(*event_info).stream_stop_info };
            if info.is_fatal_error {
                error!(
                    "Fatal packet monitor stream error with reason: {}",
                    info.reason
                );
            } else {
                debug!("Packet monitor stream stopped with reason: {}", info.reason);
            }
        }
        c_api::PacketMonitorStreamEventKind::PacketMonitorStreamEventFatalError => {
            error!("Fatal packet monitor stream event");
        }
        c_api::PacketMonitorStreamEventKind::PacketMonitorStreamEventProcessInfo => {
            let info = unsafe { &(*event_info).stream_process_info };
            if info.reason == ERROR_INSUFFICIENT_BUFFER {
                let count = stats.oversized.fetch_add(1, Ordering::Relaxed) + 1;
                stats
                    .largest_oversized
                    .fetch_max(info.packet_length, Ordering::Relaxed);
                // Every capture point of a packet reports it, so these come in bursts.
                if count == 1 {
                    warn!(
                        "Dropped a packet of length {} that doesn't fit the stream's buffer, more of these are only counted",
                        info.packet_length
                    );
                } else {
                    debug!(
                        "Dropped a packet of length {} that doesn't fit the stream's buffer ({count} so far)",
                        info.packet_length
                    );
                }
                return;
            }

            stats.other_warnings.fetch_add(1, Ordering::Relaxed);
            if info.is_warning {
                warn!(
                    "Packet monitor stream warning reason: {}, packet length: {}",
                    info.reason, info.packet_length
                );
            } else {
                error!(
                    "Packet monitor stream error reason: {}, packet length: {}",
                    info.reason, info.packet_length
                );
            }
        }
    }
}

extern "stdcall" fn data_callback(
    context: *mut c_void,
    data: *const c_api::PacketMonitorStreamDataDescriptor,
) {
    let start = std::time::Instant::now();
    let context = unsafe { &mut *(context as UserContext) };

    let descriptor = unsafe { &(*data) };

    let metadata: &c_api::PacketMonitorStreamMetadata = unsafe {
        &*(descriptor.data.add(descriptor.metadata_offset as usize)
            as *const c_api::PacketMonitorStreamMetadata)
    };

    trace!("Packet type: {:?}", metadata.packet_type);

    // These are running totals, so they're repeated on every packet after the
    // first miss. Only an increase says anything.
    if let Some(more) = raise_total(
        &context.stats.missed_write,
        descriptor.missed_packet_write_count,
    ) {
        warn!(
            "missed writing {more} more packets ({} in total)",
            descriptor.missed_packet_write_count
        );
    }

    if let Some(more) = raise_total(
        &context.stats.missed_read,
        descriptor.missed_packet_read_count,
    ) {
        warn!(
            "missed reading {more} more packets ({} in total)",
            descriptor.missed_packet_read_count
        );
    }

    let packet_payload =
        unsafe { (descriptor.data as *const u8).add(descriptor.packet_offset as usize) };
    let packet_payload = slice_from_raw_parts(packet_payload, descriptor.packet_length as usize);
    let mut packet_payload_vector = Vec::new();
    packet_payload_vector.extend_from_slice(unsafe { &*packet_payload });

    // trace!("Cloned time: {:?}", start.elapsed().as_nanos());

    let packet = Packet {
        component_id: metadata.component_id,
        payload: match PacketMonitorPacketType::try_from(metadata.packet_type) {
            Ok(packet_type) => match packet_type {
                PacketMonitorPacketType::PktMonPayload_Unknown => {
                    PacketPayload::Unknown(packet_payload_vector)
                }
                PacketMonitorPacketType::PktMonPayload_Ethernet => {
                    PacketPayload::Ethernet(packet_payload_vector)
                }
                PacketMonitorPacketType::PktMonPayload_WiFi => {
                    PacketPayload::WiFi(packet_payload_vector)
                }
                PacketMonitorPacketType::PktMonPayload_IP => {
                    PacketPayload::IP(packet_payload_vector)
                }
                PacketMonitorPacketType::PktMonPayload_HTTP => {
                    PacketPayload::HTTP(packet_payload_vector)
                }
                PacketMonitorPacketType::PktMonPayload_TCP => {
                    PacketPayload::TCP(packet_payload_vector)
                }
                PacketMonitorPacketType::PktMonPayload_UDP => {
                    PacketPayload::UDP(packet_payload_vector)
                }
                PacketMonitorPacketType::PktMonPayload_ARP => {
                    PacketPayload::ARP(packet_payload_vector)
                }
                PacketMonitorPacketType::PktMonPayload_ICMP => {
                    PacketPayload::ICMP(packet_payload_vector)
                }
                PacketMonitorPacketType::PktMonPayload_ESP => {
                    PacketPayload::ESP(packet_payload_vector)
                }
                PacketMonitorPacketType::PktMonPayload_AH => {
                    PacketPayload::AH(packet_payload_vector)
                }
                PacketMonitorPacketType::PktMonPayload_L4Payload => {
                    PacketPayload::L4Payload(packet_payload_vector)
                }
            },
            Err(()) => PacketPayload::Unknown(packet_payload_vector),
        },
    };

    // let sender = context.sender.clone();
    // trace!("lock time: {:?}", start.elapsed().as_nanos());
    context.sender.send(packet).unwrap();
    // trace!("send time: {:?}", start.elapsed().as_nanos());

    #[cfg(feature = "tokio")]
    if let Some(ref notify) = context.notify {
        if let Some(notify) = notify.upgrade() {
            notify.notify_one();
        }
    }

    trace!("Total time: {:?}", start.elapsed().as_nanos());
}

impl RealTimeBackend {
    pub fn new(options: RealTimeOptions) -> std::io::Result<Self> {
        let api = c_api::PacketMonitorApi::new()?;

        #[cfg(feature = "tokio")]
        let notify = Some(std::sync::Arc::new(tokio::sync::Notify::new()));

        let mut handle = c_api::PacketMonitorHandle::default();
        (api.initialize)(
            c_api::PACKETMONITOR_API_VERSION,
            std::ptr::null_mut(),
            &mut handle,
        )
        .ok()?;
        trace!("Initialized handle {:?}", handle);

        let mut session = c_api::PacketMonitorSession::default();
        (api.create_live_session)(handle, w!("PktMon Rust"), &mut session).ok()?;

        trace!("Created session {:?}", session);

        let (sender, receiver) = mpsc::channel();
        let stats = Arc::new(StreamStats::default());
        let mut truncation_size = options.truncation_size;
        if options.lift_size_limits {
            // Before the stream is created: its constructor and reader thread are
            // where the limits apply.
            let lifted = patch::lift_size_limits(api.module);
            stats.size_limits_lifted.store(lifted, Ordering::Relaxed);
            if !lifted {
                truncation_size = truncation_size.min(MAX_TRUNCATION_SIZE);
            }
        }

        let context_box = Box::new(MonitorContext {
            sender,
            stats: stats.clone(),

            #[cfg(feature = "tokio")]
            notify: notify.clone().map(|n| std::sync::Arc::downgrade(&n)),
        });
        let context_ptr = &*context_box as *const _;

        let stream_config = c_api::PacketMonitorRealTimeStreamConfiguration {
            user_context: context_ptr as *mut c_void,
            event_callback: event_callback as *mut _,
            data_callback: data_callback as *mut _,
            buffer_size_multiplier: options.buffer_size_multiplier,
            truncation_size,
        };
        debug!("Creating stream with {options:?}");

        let mut stream = c_api::PacketMonitorRealTimeStream::default();
        (api.create_realtime_stream)(handle, &stream_config, &mut stream).ok()?;

        trace!("Created stream {:?}", stream);

        install_shutdown_hook(move || {
            if let Ok(api) = c_api::PacketMonitorApi::new() {
                (api.close_realtime_stream)(stream);
                (api.close_session_handle)(session);
                (api.uninitialize)(handle);
            }
        });

        // Dropping this closes the stream, which uses the context.
        let backend = RealTimeBackend {
            api,

            handle,
            session,
            stream,

            context: context_box,

            receiver,
            stats,

            #[cfg(feature = "tokio")]
            notify,

            loaded: true,
        };
        (backend.api.attach_output_to_session)(session, stream).ok()?;
        Ok(backend)
    }

    pub fn stats(&self) -> CaptureStats {
        self.stats.snapshot()
    }

    // TODO: Expose this in the API, allow for filtering components
    #[allow(dead_code)]
    fn list_data_sources(
        &self,
    ) -> std::io::Result<Vec<c_api::PacketMonitorDataSourceSpecification>> {
        let mut bytes_needed = 0;

        (self.api.enum_data_sources)(
            self.handle,
            c_api::PacketMonitorDataSourceKind::PacketMonitorDataSourceKindAll,
            true,
            0,
            &mut bytes_needed,
            std::ptr::null_mut(),
        )
        .ok()?;

        let align = std::mem::align_of::<PacketMonitorDataSourceList>();
        let layout = Layout::from_size_align(bytes_needed as usize, align).unwrap();
        let buffer: *mut PacketMonitorDataSourceList =
            unsafe { std::alloc::alloc_zeroed(layout).cast() };

        trace!("Bytes needed: {}, align: {}", bytes_needed, align);

        (self.api.enum_data_sources)(
            self.handle,
            c_api::PacketMonitorDataSourceKind::PacketMonitorDataSourceKindAll,
            true,
            bytes_needed,
            &mut bytes_needed,
            buffer,
        )
        .ok()?;

        let buf_as_slice = slice_from_raw_parts(buffer as *const u8, bytes_needed as usize);
        let mut vec = Vec::<u8>::new();
        vec.extend_from_slice(unsafe { &*buf_as_slice });
        trace!(
            "Buffer hexdump: {:?}",
            vec.iter()
                .map(|b| format!("{:02x}", b))
                .collect::<Vec<String>>()
                .join(" ")
        );

        let mut result_vec = Vec::<c_api::PacketMonitorDataSourceSpecification>::new();

        unsafe {
            let data_sources = &*buffer;

            trace!("Data sources: {:?}", data_sources);

            for i in 0..data_sources.num_data_sources {
                let data_source = {
                    let ptrptr = data_sources.data_sources.as_ptr();
                    &**(ptrptr.add(i as usize))
                };

                let name = OsString::from_wide(
                    &data_source.name[..data_source
                        .name
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(data_source.name.len())],
                );
                let description = OsString::from_wide(
                    &data_source.description[..data_source
                        .description
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(data_source.description.len())],
                );

                trace!(
                    "Data source: {:?} - {:?} - id: {} - secondary_id: {} - parent_id: {} - is_present: {}",
                    name,
                    description,
                    data_source.id,
                    data_source.secondary_id,
                    data_source.parent_id,
                    data_source.is_present
                );

                result_vec.push(data_source.clone());
            }
        };

        unsafe {
            std::alloc::dealloc(buffer.cast(), layout);
        }

        Ok(result_vec)
    }
}

impl CaptureBackend for RealTimeBackend {
    fn start(&mut self) -> std::io::Result<()> {
        info!("Setting session active");
        (self.api.set_session_active)(self.session, true).ok()?;

        Ok(())
    }

    fn stop(&mut self) -> std::io::Result<()> {
        info!("Setting session inactive");
        (self.api.set_session_active)(self.session, false).ok()?;

        Ok(())
    }

    fn unload(&mut self) -> std::io::Result<()> {
        if self.loaded {
            debug!("Closing stream");
            (self.api.close_realtime_stream)(self.stream);

            debug!("Closing session");
            (self.api.close_session_handle)(self.session);

            debug!("Uninitializing");
            (self.api.uninitialize)(self.handle);

            self.loaded = false;
        }

        Ok(())
    }

    fn add_filter(&mut self, filter: PktMonFilter) -> std::io::Result<()> {
        info!("Adding filter");
        (self.api.add_capture_constraint)(self.session, &filter.into()).ok()?;

        Ok(())
    }

    fn next_packet(&self) -> Result<Packet, mpsc::RecvError> {
        debug!("Receiving packet");
        self.receiver.recv()
    }

    fn next_packet_timeout(&self, timeout: Duration) -> Result<Packet, mpsc::RecvTimeoutError> {
        debug!("Receiving packet with timeout");
        self.receiver.recv_timeout(timeout)
    }

    fn try_next_packet(&self) -> Result<Packet, mpsc::TryRecvError> {
        self.receiver.try_recv()
    }

    #[cfg(feature = "tokio")]
    fn notify(&self) -> Option<std::sync::Arc<tokio::sync::Notify>> {
        self.notify.clone()
    }
}

impl Drop for RealTimeBackend {
    fn drop(&mut self) {
        self.unload().unwrap();
    }
}
