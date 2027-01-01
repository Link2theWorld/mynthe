//! HTTP/2 连接的后台收发驱动：单任务同时读写 TLS、分发帧、维护空闲退出与断线探测。
//!
//! 管：TLS 读写循环、控制帧处理（`SETTINGS`、`PING`、`GOAWAY`、`WINDOW_UPDATE`）、
//! 空闲不发心跳、有流无回音时发 PING。
//! 不管：帧字节解析（在 `h2_frame`）、流接口（在 `h2_stream`）、连接池（在 `pool`）。

use std::collections::VecDeque;
use std::pin::Pin;
use std::sync::{Arc, PoisonError, Weak};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Buf;
use hello::browser::SslStream;
use hello::wire::Reader;
use pool::Buf as PoolBuf;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::watch;
use tokio::time::{Instant, Sleep, sleep_until};

use super::h2_conn::{CONN_STEP, Conn, STREAM_STEP, wake_opt};
use super::h2_frame::{
    F_CONTINUATION, F_DATA, F_GOAWAY, F_HEADERS, F_PING, F_PRIORITY, F_PUSH_PROMISE, F_RST_STREAM,
    F_SETTINGS, F_WINDOW_UPDATE, FLAG_ACK, FLAG_END_HEADERS, FLAG_END_STREAM, FLAG_PRIORITY,
    FrameRx, HEADER_TABLE_SIZE, MAX_FRAME, MAX_HEADER_LIST, MAX_WINDOW, RawFrame, parse_status,
    send_window_update, strip_padding, write_frame_head,
};
use super::hpack::Decoder;
use super::pool::Pool;
use crate::LineError;
use crate::shell::Below;

/// 驱动一条 HTTP/2 连接直到断开、排空或线路关闭。
pub async fn drive(
    tls: SslStream<Below>,
    conn: Arc<Conn>,
    pool: Option<Weak<Pool>>,
    mut stop: watch::Receiver<bool>,
) {
    let mut driver = Driver::new(tls, conn.clone());
    tokio::select! {
        biased;
        _ = stop.changed() => {}
        () = std::future::poll_fn(|cx| driver.poll(cx)) => {}
    }
    conn.fail(LineError::Closed);
    if let Some(pool) = pool.and_then(|p| p.upgrade()) {
        pool.retire(&conn);
    }
}

struct Driver {
    tls: SslStream<Below>,
    conn: Arc<Conn>,
    writing: Option<(Vec<u8>, usize)>,
    pending_recs: VecDeque<Vec<u8>>,
    rx: FrameRx,
    hpack: Decoder,
    pending_headers: Option<PendingHeaders>,
    asked_ping: Option<(Instant, u64)>,
    empty_since: Instant,
    timer: Pin<Box<Sleep>>,
}

struct PendingHeaders {
    stream_id: u32,
    end_stream: bool,
    buf: Vec<u8>,
}

enum Probe {
    Wait(Instant),
    Ping,
    Stop,
}

impl Driver {
    fn new(tls: SslStream<Below>, conn: Arc<Conn>) -> Self {
        let now = Instant::now();
        Self {
            tls,
            conn,
            writing: None,
            pending_recs: VecDeque::new(),
            rx: FrameRx::default(),
            hpack: Decoder::new(HEADER_TABLE_SIZE as usize),
            pending_headers: None,
            asked_ping: None,
            empty_since: now,
            timer: Box::pin(sleep_until(now + Duration::from_secs(3600))),
        }
    }

    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        for _ in 0..8 {
            if self.conn.is_dead() {
                return Poll::Ready(());
            }
            let now = Instant::now();
            let beat_due = match self.drain_writes(now, cx) {
                Ok(due) => due,
                Err(e) => {
                    self.conn.fail(e);
                    return Poll::Ready(());
                }
            };
            match self.poll_read_frames(cx) {
                Poll::Ready(Err(e)) => {
                    self.conn.fail(e);
                    return Poll::Ready(());
                }
                Poll::Ready(Ok(true)) => continue,
                Poll::Ready(Ok(false)) => return Poll::Ready(()),
                Poll::Pending => {}
            }
            match self.check_liveness(now, beat_due, cx) {
                Poll::Ready(true) => continue,
                Poll::Ready(false) => return Poll::Ready(()),
                Poll::Pending => return Poll::Pending,
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    /// 持续从整形器取记录并写进 TLS，直到队列空（已登记唤醒器）或底层写缓冲满。
    fn drain_writes(
        &mut self,
        now: Instant,
        cx: &mut Context<'_>,
    ) -> Result<Option<Instant>, LineError> {
        for _ in 0..8 {
            if self.writing.is_none() && self.pending_recs.is_empty() {
                let (recs, due) = self.conn.shaper.take(now, cx.waker());
                if recs.is_empty() {
                    return Ok(due);
                }
                self.pending_recs.extend(recs);
            }
            match self.poll_write_recs(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Err(e),
                Poll::Pending => return Ok(None),
            }
        }
        cx.waker().wake_by_ref();
        Ok(None)
    }

    fn poll_write_recs(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), LineError>> {
        loop {
            if self.writing.is_none() {
                let Some(next) = self.pending_recs.pop_front() else {
                    return Poll::Ready(Ok(()));
                };
                self.writing = Some((next, 0));
            }
            let Some((buf, off)) = self.writing.as_mut() else {
                return Poll::Ready(Ok(()));
            };
            let slice = buf.get(*off..).unwrap_or_default();
            match Pin::new(&mut self.tls).poll_write(cx, slice) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(_)) | Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(LineError::Closed));
                }
                Poll::Ready(Ok(n)) => {
                    *off += n;
                    if *off >= buf.len() {
                        self.writing = None;
                    }
                }
            }
        }
    }

    /// 返回 `Ok(true)` 表示有新控制帧或更多数据要接着处理，`Ok(false)` 表示对端正常关闭。
    fn poll_read_frames(&mut self, cx: &mut Context<'_>) -> Poll<Result<bool, LineError>> {
        // 借用池中大缓冲一次多收几条记录，函数结束（包括返回 Pending 时）即归还，空闲不占内存。
        let mut scratch = PoolBuf::large();
        let mut need_write = false;
        for _ in 0..8 {
            let mut rb = ReadBuf::new(&mut scratch);
            match Pin::new(&mut self.tls).poll_read(cx, &mut rb) {
                Poll::Pending => {
                    return if need_write { Poll::Ready(Ok(true)) } else { Poll::Pending };
                }
                Poll::Ready(Err(_)) => return Poll::Ready(Err(LineError::Closed)),
                Poll::Ready(Ok(())) => {
                    let filled = rb.filled();
                    if filled.is_empty() {
                        return Poll::Ready(Ok(false));
                    }
                    need_write |= self.feed_bytes(filled)?;
                }
            }
        }
        Poll::Ready(Ok(true))
    }

    fn feed_bytes(&mut self, mut data: &[u8]) -> Result<bool, LineError> {
        let mut need_write = false;
        while !data.is_empty() {
            if let Some(frame) = self.rx.push(&mut data)? {
                need_write |= self.handle_frame(frame)?;
            }
        }
        Ok(need_write)
    }

    fn handle_frame(&mut self, frame: RawFrame) -> Result<bool, LineError> {
        if self.pending_headers.is_some() && frame.kind != F_CONTINUATION {
            return Err(LineError::Protocol("HTTP/2 头块被打断"));
        }
        match frame.kind {
            F_DATA => self.on_data(frame),
            F_HEADERS => self.on_headers(frame),
            F_CONTINUATION => self.on_continuation(frame),
            F_SETTINGS => self.on_settings(frame),
            F_WINDOW_UPDATE => self.on_window_update(frame).map(|()| false),
            F_PING => self.on_ping(frame),
            F_RST_STREAM => self.on_rst(frame).map(|()| false),
            F_GOAWAY => self.on_goaway(frame).map(|()| false),
            F_PRIORITY => {
                if frame.payload.len() != 5 || frame.stream_id == 0 {
                    return Err(LineError::Protocol("HTTP/2 优先级帧不对"));
                }
                Ok(false)
            }
            F_PUSH_PROMISE => Err(LineError::Protocol("服务器发了禁止的推送帧")),
            _ => {
                // RFC 9113 第 4.1 节：忽略未知帧（含 0xfa 填充帧），同时通知整形器放行下一拍。
                self.conn.shaper.got();
                Ok(false)
            }
        }
    }

    fn on_data(&mut self, frame: RawFrame) -> Result<bool, LineError> {
        if frame.stream_id == 0 {
            return Err(LineError::Protocol("数据帧流编号为零"));
        }
        let raw_len = u32::try_from(frame.payload.len()).unwrap_or(0);
        let body = strip_padding(frame.payload, frame.flags)?;
        let end_stream = frame.flags & FLAG_END_STREAM != 0;
        self.conn.note_busy(raw_len as usize);
        let (mut conn_give, mut stream_give) = (0u32, 0u32);
        {
            let mut g = self.conn.lock();
            g.conn_recv_win -= i64::from(raw_len);
            if g.conn_recv_win < 0 {
                return Err(LineError::Protocol("对方发的数据超过连接窗口"));
            }
            g.unacked = g.unacked.saturating_add(raw_len);
            if g.unacked >= CONN_STEP {
                conn_give = std::mem::take(&mut g.unacked);
                g.conn_recv_win += i64::from(conn_give);
            }
            if let Some(s) = g.streams.get(&frame.stream_id) {
                let mut si = s.lock();
                si.recv_win -= i64::from(raw_len);
                if si.recv_win < 0 {
                    return Err(LineError::Protocol("对方发的数据超过流窗口"));
                }
                let pad_bytes = raw_len.saturating_sub(u32::try_from(body.len()).unwrap_or(0));
                if !body.is_empty() {
                    si.bufs.push_back(body);
                }
                si.recvd = si.recvd.saturating_add(pad_bytes);
                if si.recvd >= STREAM_STEP && !end_stream && si.err.is_none() {
                    stream_give = std::mem::take(&mut si.recvd);
                    si.recv_win += i64::from(stream_give);
                }
                si.eof |= end_stream;
                wake_opt(&mut si.read_waker);
            }
        }
        if conn_give > 0 {
            send_window_update(&self.conn.shaper, 0, conn_give);
        }
        if stream_give > 0 {
            send_window_update(&self.conn.shaper, frame.stream_id, stream_give);
        }
        self.conn.shaper.got();
        Ok(conn_give > 0 || stream_give > 0)
    }

    fn on_headers(&mut self, frame: RawFrame) -> Result<bool, LineError> {
        if frame.stream_id == 0 {
            return Err(LineError::Protocol("头帧流编号为零"));
        }
        let mut body = strip_padding(frame.payload, frame.flags)?;
        if frame.flags & FLAG_PRIORITY != 0 {
            if body.len() < 5 {
                return Err(LineError::Protocol("头帧优先级字段不完整"));
            }
            body.advance(5);
        }
        let end_stream = frame.flags & FLAG_END_STREAM != 0;
        if frame.flags & FLAG_END_HEADERS != 0 {
            self.finish_headers(frame.stream_id, end_stream, &body)?;
        } else {
            self.pending_headers =
                Some(PendingHeaders { stream_id: frame.stream_id, end_stream, buf: body.to_vec() });
        }
        Ok(false)
    }

    fn on_continuation(&mut self, frame: RawFrame) -> Result<bool, LineError> {
        let Some(mut pending) = self.pending_headers.take() else {
            return Err(LineError::Protocol("多余的续头帧"));
        };
        if pending.stream_id != frame.stream_id {
            return Err(LineError::Protocol("续头帧流编号不符"));
        }
        if pending.buf.len().saturating_add(frame.payload.len()) > MAX_HEADER_LIST as usize {
            return Err(LineError::Protocol("响应头太长"));
        }
        pending.buf.extend_from_slice(&frame.payload);
        if frame.flags & FLAG_END_HEADERS != 0 {
            self.finish_headers(pending.stream_id, pending.end_stream, &pending.buf)?;
        } else {
            self.pending_headers = Some(pending);
        }
        Ok(false)
    }

    fn finish_headers(
        &mut self,
        stream_id: u32,
        end_stream: bool,
        block: &[u8],
    ) -> Result<(), LineError> {
        let mut status = 0u16;
        self.hpack.decode(block, MAX_HEADER_LIST as usize, |k, v| {
            if k == b":status" && status == 0 {
                status = parse_status(v);
            }
        })?;
        let g = self.conn.lock();
        if let Some(s) = g.streams.get(&stream_id) {
            let mut si = s.lock();
            if si.status == 0 && status >= 200 {
                si.status = status;
            }
            si.eof |= end_stream;
            si.wake_all();
        }
        Ok(())
    }

    fn on_settings(&mut self, frame: RawFrame) -> Result<bool, LineError> {
        if frame.stream_id != 0 {
            return Err(LineError::Protocol("设置帧流编号不为零"));
        }
        if frame.flags & FLAG_ACK != 0 {
            return if frame.payload.is_empty() {
                Ok(false)
            } else {
                Err(LineError::Protocol("设置确认帧不为空"))
            };
        }
        if !frame.payload.len().is_multiple_of(6) {
            return Err(LineError::Protocol("设置帧长度不对"));
        }
        let table_limit = self.apply_settings(&frame.payload)?;
        if let Some(limit) = table_limit {
            self.conn.enc.lock().unwrap_or_else(PoisonError::into_inner).set_max_table_size(limit);
        }
        let mut ack = Vec::with_capacity(9);
        write_frame_head(&mut ack, 0, F_SETTINGS, FLAG_ACK, 0);
        self.conn.shaper.control(ack);
        Ok(true)
    }

    fn apply_settings(&self, payload: &[u8]) -> Result<Option<usize>, LineError> {
        let mut r = Reader::new(payload);
        let mut table_limit = None;
        let mut g = self.conn.lock();
        while !r.is_empty() {
            let id = r.u16().ok_or(LineError::Protocol("设置帧不对"))?;
            let val = u32::from_be_bytes(r.array::<4>().ok_or(LineError::Protocol("设置帧不对"))?);
            match id {
                1 => table_limit = Some((val as usize).min(HEADER_TABLE_SIZE as usize)),
                3 => g.max_streams = (val as usize).min(1 << 20),
                4 => {
                    if i64::from(val) > MAX_WINDOW {
                        return Err(LineError::Protocol("对方初始窗口越界"));
                    }
                    let delta = i64::from(val) - g.peer_init_win;
                    g.peer_init_win = i64::from(val);
                    for s in g.streams.values() {
                        let mut si = s.lock();
                        si.send_win += delta;
                        if si.send_win > MAX_WINDOW {
                            return Err(LineError::Protocol("流窗口溢出"));
                        }
                        wake_opt(&mut si.write_waker);
                    }
                }
                5 => {
                    let v = val as usize;
                    if !(MAX_FRAME..=0x00ff_ffff).contains(&v) {
                        return Err(LineError::Protocol("帧大小设置越界"));
                    }
                    g.max_frame = v.min(MAX_FRAME);
                }
                _ => {}
            }
        }
        Ok(table_limit)
    }

    fn on_window_update(&mut self, frame: RawFrame) -> Result<(), LineError> {
        let raw = frame.payload.first_chunk::<4>().ok_or(LineError::Protocol("窗口帧长度不对"))?;
        if frame.payload.len() != 4 {
            return Err(LineError::Protocol("窗口帧长度不对"));
        }
        let inc = i64::from(u32::from_be_bytes(*raw) & 0x7fff_ffff);
        if inc == 0 {
            return Err(LineError::Protocol("窗口增量为零"));
        }
        let mut g = self.conn.lock();
        if frame.stream_id == 0 {
            g.conn_send_win += inc;
            if g.conn_send_win > MAX_WINDOW {
                return Err(LineError::Protocol("连接窗口溢出"));
            }
            for s in g.streams.values() {
                wake_opt(&mut s.lock().write_waker);
            }
        } else if let Some(s) = g.streams.get(&frame.stream_id) {
            let mut si = s.lock();
            si.send_win += inc;
            if si.send_win > MAX_WINDOW {
                return Err(LineError::Protocol("流窗口溢出"));
            }
            wake_opt(&mut si.write_waker);
        }
        Ok(())
    }

    fn on_ping(&mut self, frame: RawFrame) -> Result<bool, LineError> {
        if frame.stream_id != 0 || frame.payload.len() != 8 {
            return Err(LineError::Protocol("心跳帧不对"));
        }
        if frame.flags & FLAG_ACK != 0 {
            self.asked_ping = None;
            return Ok(false);
        }
        let mut pong = Vec::with_capacity(17);
        write_frame_head(&mut pong, 8, F_PING, FLAG_ACK, 0);
        pong.extend_from_slice(&frame.payload);
        self.conn.shaper.control(pong);
        Ok(true)
    }

    fn on_rst(&mut self, frame: RawFrame) -> Result<(), LineError> {
        if frame.stream_id == 0 || frame.payload.len() != 4 {
            return Err(LineError::Protocol("重置帧不对"));
        }
        let mut g = self.conn.lock();
        if let Some(s) = g.streams.remove(&frame.stream_id) {
            let mut si = s.lock();
            if si.err.is_none() && !(si.eof && si.sent) {
                si.err = Some(LineError::Closed);
            }
            si.wake_all();
        }
        Ok(())
    }

    fn on_goaway(&mut self, frame: RawFrame) -> Result<(), LineError> {
        if frame.stream_id != 0 || frame.payload.len() < 8 {
            return Err(LineError::Protocol("告别帧不对"));
        }
        let last_id =
            u32::from_be_bytes(*frame.payload.first_chunk::<4>().unwrap_or(&[0; 4])) & 0x7fff_ffff;
        let mut g = self.conn.lock();
        g.draining = true;
        g.streams.retain(|&id, s| {
            if id > last_id {
                let mut si = s.lock();
                si.err.get_or_insert(LineError::Closed);
                si.wake_all();
                false
            } else {
                true
            }
        });
        Ok(())
    }

    /// 检查空闲退出与断线探测：空闲时不发心跳，有活跃流且发出数据久无回音才发 PING。
    fn check_liveness(
        &mut self,
        now: Instant,
        beat_due: Option<Instant>,
        cx: &mut Context<'_>,
    ) -> Poll<bool> {
        let timing = self.conn.timing;
        let (idle, drained, age_due) = {
            let mut g = self.conn.lock();
            g.driver_waker = Some(cx.waker().clone());
            let active = g.streams.len() + g.reserved;
            let quota_hit = self.conn.quota > 0 && g.opened >= self.conn.quota;
            let age = now.saturating_duration_since(self.conn.born);
            let drained = active == 0 && (g.draining || (quota_hit && age >= timing.min_age));
            let age_due = (active == 0 && quota_hit && age < timing.min_age)
                .then_some(self.conn.born + timing.min_age);
            (active == 0, drained, age_due)
        };
        if drained {
            return Poll::Ready(false);
        }
        let check_due = match self.next_probe_due(now, idle, age_due) {
            Probe::Wait(due) => due,
            Probe::Ping => return Poll::Ready(true),
            Probe::Stop => return Poll::Ready(false),
        };
        let due = beat_due.map_or(check_due, |b| b.min(check_due));
        self.timer.as_mut().reset(due);
        if self.timer.as_mut().poll(cx).is_ready() { Poll::Ready(true) } else { Poll::Pending }
    }

    fn next_probe_due(&mut self, now: Instant, idle: bool, age_due: Option<Instant>) -> Probe {
        let timing = self.conn.timing;
        if idle {
            self.asked_ping = None;
            let idle_due = self.empty_since + timing.idle;
            if now >= idle_due {
                return Probe::Stop;
            }
            return Probe::Wait(age_due.map_or(idle_due, |d| d.min(idle_due)));
        }
        self.empty_since = now;
        if let Some((asked_at, count)) = self.asked_ping {
            if self.conn.pulse.count() > count {
                self.asked_ping = None;
                return Probe::Wait(now + timing.stale);
            }
            if now >= asked_at + timing.patience {
                self.conn.fail(LineError::Timeout);
                return Probe::Stop;
            }
            return Probe::Wait(asked_at + timing.patience);
        }
        let wait = self.conn.pulse.waiting();
        if wait >= timing.stale {
            let mut ping = Vec::with_capacity(17);
            write_frame_head(&mut ping, 8, F_PING, 0, 0);
            ping.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0, 0]);
            self.conn.shaper.control(ping);
            self.asked_ping = Some((now, self.conn.pulse.count()));
            return Probe::Ping;
        }
        let left = timing.stale.saturating_sub(wait).max(Duration::from_millis(50));
        Probe::Wait(now + left)
    }
}
