#!/usr/bin/env python3
from __future__ import annotations

import argparse
from collections import Counter, deque
from concurrent.futures import ThreadPoolExecutor
from contextlib import suppress
import json
import math
import numpy as np
import select
import signal
import socket
import struct
import time
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Optional

if __package__:
    from .duml_gen import _crc8 as dji_crc8, _crc16 as dji_crc16
else:
    from duml_gen import _crc8 as dji_crc8, _crc16 as dji_crc16

V1_HEADER_LEN = 11
V1_TAIL_LEN = 2
V2_HEADER_CRC_OFFSET = 23
V2_MSG_OFFSET = 24
V2_PAYLOAD_OFFSET = 27
V2_MIN_FRAME_LEN = 29
PERCEPTION_1E61_HEADER_LEN = 69
PERCEPTION_POINT = struct.Struct("<HfffH")

MSG_NAMES = {
    0x03AF: "v1_03af_unknown",
    0x03D7: "recorder_rpc",
    0x0E01: "v1_0e01_unknown",
    0x1E09: "motor_enable",
    0x1E0A: "motor_disable",
    0x1E0B: "radar_imu_inter_pack",
    0x1E0D: "angle_sync",
    0x1E0F: "motor_bottom_data_pack",  # ESC→app periodic feedback (44B)
    0x1E21: "flight_pos",
    0x1E22: "flight_ctrl",
    0x1E25: "flight_debug",
    0x1E26: "sample_ctrl",
    0x1E27: "time_sync",
    0x1E32: "avoidance_result_alt",
    0x1E61: "perception_v2",
    0x1E62: "avoidance_result_fc",
    0x1E80: "motor_speed",           # app→ESC speed setpoint (2B)
    0x1E81: "motor_source_pos",      # app→ESC fix-mode source/position (6B)
    0x1E82: "motor_stop",            # app→ESC stop (0B)
    0x1E83: "hms_switch",            # app→ESC start/stop (1B), ACK unlocks unk_282DEC
    0x1EF9: "motor_state_f9",        # app→ESC periodic state-2 toggle (1B)
    0x1EFC: "req_or_terminate_data",
    0x1EFD: "data_transfer_reply",
    0x1EFE: "motor_state_query",     # app↔ESC internal-state get
    0x00F0: "blackbox_v2",
    0x2243: "v1_2243_unknown",
}

# Motor/ESC-oriented cmd_ids under cmd_set=0x1E that travel through the
# FC→CAN bridge path on a real aircraft. On bench the radar has no CAN, so
# we either transparently forward these to a connected ESC via SocketCAN
# (--can-bridge), replay a captured stream (--replay-esc), or simulate
# the ESC side in software (--sim-esc).
MOTOR_CMD_IDS = {
    0x09: "motor_enable",
    0x0A: "motor_disable",
    0x0D: "angle_sync",
    0x0F: "bottom_data_pack",
    0x80: "motor_speed",
    0x81: "motor_source_pos",
    0x82: "motor_stop",
    0x83: "hms_switch",
    0xF9: "motor_state_f9",
    0xFE: "motor_state_query",
}

PERCEPTION_SUBTYPE_NAMES = {
    0: "ground_points",
    1: "wire_candidates",
    2: "pcla_obstacle_candidates",
}

PERCEPTION_DDS_HINTS = {
    0: "/device/payload/2/data/radar_data_ground (tentative)",
    2: "/device/payload/2/data/radar_data_obstacle (tentative)",
}


@dataclass
class V1Frame:
    total_len: int
    sender: int
    receiver: int
    seq: int
    flags: int
    msg_id: int
    payload: bytes


@dataclass
class V2Frame:
    total_len: int
    seq: int
    sender: int
    receiver: int
    msg_id: int
    payload: bytes


@dataclass
class ReplayEvent:
    """One ESC→app DUML frame sourced from a captured duml.jsonl."""
    rel_ts: float          # seconds relative to the first CAN_TO_UDP frame
    frame: bytes           # full DUML bytes ready to sendto app.elf
    cmd_set: int
    cmd_id: int


def load_replay_events(jsonl_path: str, only_motor: bool = False) -> list[ReplayEvent]:
    """Read a captured can/duml.jsonl, return ESC→app (CAN_TO_UDP) events
    with timestamps normalized so the first event is at t=0. Invalid or
    unparseable records are silently skipped."""
    events: list[ReplayEvent] = []
    path = Path(jsonl_path)
    with path.open() as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                r = json.loads(line)
            except json.JSONDecodeError:
                continue
            if r.get("dir") != "CAN_TO_UDP" or r.get("parse_error"):
                continue
            try:
                frame = bytes.fromhex(r["frame_hex"])
                cs = int(r.get("cmd_set", "0x00"), 0)
                ci = int(r.get("cmd_id", "0x00"), 0)
            except (KeyError, ValueError):
                continue
            if only_motor and cs != 0x1E:
                continue
            events.append(ReplayEvent(
                rel_ts=r["ts"], frame=frame, cmd_set=cs, cmd_id=ci,
            ))
    if not events:
        return events
    events.sort(key=lambda e: e.rel_ts)
    t0 = events[0].rel_ts
    for e in events:
        e.rel_ts -= t0
    return events


@dataclass
class PeriodicTask:
    name: str
    interval: float
    builder: Callable[[], bytes]
    msg_id: int
    next_at: float = 0.0
    sender: Optional[int] = None     # None → use ClientConfig.sender
    receiver: Optional[int] = None   # None → use ClientConfig.receiver
    flags: Optional[int] = None      # None → use ClientConfig.flags


@dataclass
class ClientConfig:
    local_ip: str = "192.168.8.1"
    radar_ip: str = "192.168.8.2"
    control_local_port: int = 50007
    control_remote_port: int = 50007
    v2_local_port: int = 40204
    sender: int = 0x03
    receiver: int = 0x00
    flags: int = 0x00
    capture_dir: Optional[str] = None
    plot: bool = False
    plot_range_m: float = 25.0
    plot_history_sec: float = 3.0
    plot_refresh_hz: float = 10.0
    plot_wire_window_sec: float = 1.0
    plot_ground_window_sec: float = 2.0
    plot_terrain: str = "generic"      # generic | ground | mountain | fruiter
    pos_hz: float = 20.0
    debug_hz: float = 2.0
    time_hz: float = 10.0
    dump_entries: int = 3
    send_motor_start: bool = False
    motor_start_subid: int = 1
    send_sample_start: bool = False
    send_sample_mark: bool = False
    send_data_start_type: Optional[int] = None
    send_data_end_type: Optional[int] = None
    lat_deg: float = 0.0
    lon_deg: float = 0.0
    pos_x_m: float = 0.0
    pos_y_m: float = 0.0
    pos_z_m: float = 0.0
    vel_x_mps: float = 0.0
    vel_y_mps: float = 0.0
    vel_z_mps: float = 0.0
    aux_x: float = 0.0
    aux_y: float = 0.0
    aux_z: float = 0.0
    flight_mode: int = 2
    # Seconds to send flight_mode=1 before switching to flight_mode (above).
    # Reverse-engineered requirement: pm state machine in sub_65F10 only
    # lets the radar switch into pm3 on the 1→2 transition. 0 disables the
    # ramp (for backwards compatibility).
    fm_ramp_sec: float = 3.0
    flight_flags: int = 0
    gps_valid: int = 1
    pose_tag: int = 0
    sim_axis: Optional[str] = None
    sim_amplitude_m: float = 0.0
    sim_period_sec: float = 6.0
    flight_debug_hex: Optional[str] = None
    rti_history: int = 200
    rti_mode: bool = False
    # ── FC-bridge / ESC-sim extension ───────────────────────────────────
    # app.elf emits motor DUML (cmd_set=0x1E) expecting the FC to relay to
    # ESC over CAN. On bench we either bridge to a real SocketCAN ESC
    # (--can-bridge), or simulate ESC in software (--sim-esc).
    can_bridge: Optional[str] = None
    can_tx_id: int = 0x0A2          # our tx (ESC rx) — decode_link_id(0x520518A2)
    can_rx_id: int = 0x0A3          # our rx (ESC tx)
    sim_esc: bool = False
    sim_esc_fix_ok: bool = True     # bottom_data_pack byte[28]: 1 = fix OK, 0 = fault
    # --replay-esc: replay a captured can/duml.jsonl back at app.elf.
    replay_esc: Optional[str] = None
    replay_esc_loop: bool = True
    replay_esc_speed: float = 1.0
    replay_esc_only_motor: bool = False
    sim_recorder: bool = False


def build_v1_frame(msg_id: int, payload: bytes, seq: int, sender: int, receiver: int, flags: int) -> bytes:
    total_len = V1_HEADER_LEN + len(payload) + V1_TAIL_LEN
    frame = bytearray(total_len)
    frame[0] = 0x55
    frame[1] = total_len & 0xFF
    frame[2] = 0x04 | ((total_len >> 8) & 0x03)
    frame[3] = dji_crc8(frame[:3])
    frame[4] = sender & 0xFF
    frame[5] = receiver & 0xFF
    struct.pack_into("<H", frame, 6, seq & 0xFFFF)
    frame[8] = flags & 0xFF
    frame[9] = (msg_id >> 8) & 0xFF
    frame[10] = msg_id & 0xFF
    frame[11:-2] = payload
    struct.pack_into("<H", frame, total_len - 2, dji_crc16(frame[:-2]))
    return bytes(frame)


def parse_v1_frame(data: bytes) -> Optional[V1Frame]:
    if len(data) < V1_HEADER_LEN + V1_TAIL_LEN:
        return None
    if data[0] != 0x55 or (data[2] & 0xFC) != 0x04:
        return None
    total_len = data[1] | ((data[2] & 0x03) << 8)
    if total_len != len(data):
        return None
    if dji_crc8(data[:3]) != data[3]:
        return None
    recv_crc16 = struct.unpack_from("<H", data, total_len - 2)[0]
    if dji_crc16(data[:-2]) != recv_crc16:
        return None
    return V1Frame(
        total_len=total_len,
        sender=data[4],
        receiver=data[5],
        seq=struct.unpack_from("<H", data, 6)[0],
        flags=data[8],
        msg_id=(data[9] << 8) | data[10],
        payload=data[11:-2],
    )


def parse_v2_frame(data: bytes) -> Optional[V2Frame]:
    if len(data) < V2_MIN_FRAME_LEN:
        return None
    if data[0] != 0x55:
        return None
    if (data[1] & 0x3F) != 0x18:
        return None
    if (data[2] & 0xFC) != 0x08:
        return None
    total_len = struct.unpack_from("<H", data, 3)[0]
    if total_len != len(data):
        return None
    if dji_crc8(data[:V2_HEADER_CRC_OFFSET]) != data[V2_HEADER_CRC_OFFSET]:
        return None
    recv_crc16 = struct.unpack_from("<H", data, total_len - 2)[0]
    if dji_crc16(data[:-2]) != recv_crc16:
        return None
    return V2Frame(
        total_len=total_len,
        seq=struct.unpack_from("<I", data, 7)[0],
        sender=struct.unpack_from("<H", data, 12)[0],
        receiver=struct.unpack_from("<H", data, 18)[0],
        msg_id=(data[V2_MSG_OFFSET] << 8) | data[V2_MSG_OFFSET + 1],
        payload=data[V2_PAYLOAD_OFFSET:-2],
    )


def encode_scaled_i16(value: float, scale: float) -> int:
    raw = int(round(value / scale))
    return max(-32768, min(32767, raw))


def build_flight_debug_payload() -> bytes:
    payload = bytearray(38)
    # [0-27]: 7 dwords — flight debug state values (leave zero)
    # [28]: byte
    # [29]: byte
    # [30]: byte
    # [31]: bitfield byte:
    #   b0 = byte_283227/283236
    #   b1 = g_pitch_correction_enable
    #   b2 = byte_283229
    #   b3 = byte_28322A
    #   b4 = byte_28322B
    #   b5-7 = byte_28322C
    # [32]: bitfield byte:
    #   b0-2 = byte_28322D
    #   b3 = byte_28322E
    #   b4 = byte_28322F
    #   b5-6 = byte_283230
    #   b7 = partial byte_283231
    # [33]: b0 = partial byte_283231
    # [35-36]: uint16 word_283232
    # [37]: byte_283234
    # Set g_flight_debug_received=1 on radar side (just by sending this msg)
    # Enable pitch correction: set bit1 of byte[31]
    payload[31] = 0x02
    return bytes(payload)


def parse_fixed_hex_payload(spec: str, expected_len: int) -> bytes:
    text = spec.replace(" ", "").replace(":", "").replace("-", "")
    if text.startswith("0x"):
        text = text[2:]
    data = bytes.fromhex(text)
    if len(data) != expected_len:
        raise ValueError(f"expected {expected_len} bytes, got {len(data)}")
    return data


def build_time_sync_payload(counter: int, pose: bytes) -> bytes:
    return struct.pack("<IB3x", counter & 0xFFFFFFFF, 1) + pose[57:65] + pose


def build_flight_ctrl_payload(sub_id: int, start_motor: bool) -> bytes:
    payload = bytearray(7)
    payload[0] = sub_id & 0xFF
    payload[3] = 1 if start_motor else 0
    return bytes(payload)


def build_sample_ctrl_payload(sample_type: int) -> bytes:
    payload = bytearray(18)
    payload[0] = sample_type & 0xFF
    return bytes(payload)


def build_req_or_terminate_data_payload(data_flag: int, data_type: int) -> bytes:
    payload = bytearray(7)
    payload[0] = data_flag & 0xFF
    payload[1] = data_type & 0xFF
    return bytes(payload)


# ── ESC simulator templates ────────────────────────────────────────────
# These byte templates are byte-for-byte what a real ESC was observed to
# emit in cap1/radar_capture_20260417_005657/can/duml.jsonl (241s run,
# CAN-attached DJI T40 ESC). Using exact wire templates instead of
# handcrafted values is what gets app.elf to accept us as a healthy ESC.

# cmd_set=0x1E cmd_id=0x0F bottom_data_pack (44B).
# Key non-zero bytes observed constant across the whole recording:
#   [21..24] = 3b 03 59 2c    (unknown state/counter word)
#   [25]     = 1f             (status flag)
#   [26..27] = 00 00          (fix-mode angle, always 0 during running mode)
#   [28]     = 01             (fix-mode OK)
#   [29..32] = 3d 00 29 02    (unknown state block)
# Every other byte was zero across all 123 captured samples.
SIM_ESC_BOTTOM_DATA_PACK_HEX = (
    "00" * 21                     # bytes 0..20 (zero)
    + "3b03592c1f0000013d002902"  # bytes 21..32 (state block)
    + "00" * 11                   # bytes 33..43 (zero)
)
assert len(bytes.fromhex(SIM_ESC_BOTTOM_DATA_PACK_HEX)) == 44

# cmd_set=0x1E cmd_id=0x0B radar_imu_inter_pack (26B).
# Template observed: byte[0]=0x01 flag, bytes[1..13]=0, bytes[14..25] = 3
# float32 values. We set them all to 0.0 (bits 00 00 00 00) — represents
# a stationary aircraft, which is physically consistent with bench conditions.
SIM_ESC_IMU_INTER_PACK_HEX = "01" + "00" * 25
assert len(bytes.fromhex(SIM_ESC_IMU_INTER_PACK_HEX)) == 26

# cmd_set=0x1E cmd_id=0xEA keepalive (2B). 0xaaaa pattern.
SIM_ESC_KEEPALIVE_EA_HEX = "aaaa"

# cmd_set=0x00 cmd_id=0x32 activation reply (18B). ASCII SN "5F2BK5E10201EZ"
# sandwiched between small preamble/postamble.
SIM_ESC_ACTIVATION_HEX = "1310354632424b35453130323031455a0000"
assert len(bytes.fromhex(SIM_ESC_ACTIVATION_HEX)) == 18

# cmd_set=0x0E cmd_id=0x01 diagnostic (1B = 0x07).
SIM_ESC_DIAG_0E01_HEX = "07"


def build_bottom_data_pack_payload(angle_i16: int, fix_mode_ok: bool = True,
                                   status_byte25: int = 0) -> bytes:
    """Build the 44-byte cmd_internal_state_set payload that ESC pushes to
    app.elf (cmd_set=0x1E, cmd_id=0x0F).

    Reverse-engineered from sub_5FBE0 (cmd_internal_state_set_handler) and
    sub_3DC5C (get_bottom_data_pack_scaled_angle):
      - Handler requires payload size == exactly 44 bytes.
      - byte[25] is stored separately in unk_CD71F98 (status flag).
      - bytes[26..27] are int16 little-endian, scaled to degrees by
        (val + 0x8000) / 0x10000 × (264 or 268) — i.e. full int16 range
        maps to ~one motor revolution.
      - byte[28] appears to be the fix-mode OK status (=2 when ESC is
        holding position).
      - Other bytes are copied into unk_CD71FC0..FEB but not read by the
        code paths we've traced — zero-fill is safe.
    """
    payload = bytearray(44)
    payload[25] = status_byte25 & 0xFF
    struct.pack_into("<h", payload, 26,
                     max(-32768, min(32767, angle_i16)))
    payload[28] = 2 if fix_mode_ok else 0
    return bytes(payload)


def build_hms_switch_ack_payload(ack_ret: int = 0, value: int = 1) -> bytes:
    """Build the 2-byte payload that hms_switch_ack_handler (sub_3EA50)
    expects: [ack_ret, value]. ack_ret=0 & value!=0 → configure_motor_runtime
    writes unk_282DEC=2 (unblocks motor FSM state 2)."""
    return bytes([ack_ret & 0xFF, value & 0xFF])


@dataclass
class DataTransferState:
    """Reassembly state for 0x1EFD data transfer frames."""
    current_frame_index: int = -1
    expected_pkg_num: int = 0
    received_pkgs: int = 0
    data_buf: bytearray = field(default_factory=bytearray)
    chirp_count: int = 0
    col_count: int = 0
    row_count: int = 0
    frame_kind: str = "unknown"

    def reset(self, frame_index: int = -1) -> None:
        self.current_frame_index = frame_index
        self.expected_pkg_num = 0
        self.received_pkgs = 0
        self.data_buf = bytearray()
        self.chirp_count = 0
        self.col_count = 0
        self.row_count = 0
        self.frame_kind = "unknown"


def parse_data_transfer_packet(payload: bytes) -> Optional[dict[str, Any]]:
    """Parse a 0x1EFD data transfer reply payload.

    Normal data packet (781 bytes payload after V1 header strip):
      [0:2]  frame_index  uint16_le
      [2:4]  pkg_index    uint16_le
      [4]    block_shift / 0xFF=final marker
      [5]    chirp_count
      [6]    col_count (for normal) / flag (for final)
      [7]    row_count (for normal) / crc32 start (for final)
      [8:10] data_valid_num uint16_le (for normal)
      [10:12] pkg_num uint16_le (for normal)
      [12:]  data (up to 768 bytes)

    Final packet (shorter, block_shift==0xFF):
      [7:11] frame_crc32 uint32_le
      [11:13] pkg_num uint16_le
    """
    if len(payload) < 13:
        return None
    frame_index = struct.unpack_from("<H", payload, 0)[0]
    pkg_index = struct.unpack_from("<H", payload, 2)[0]
    block_shift = payload[4]

    if block_shift == 0xFF:
        # Final packet
        chirp_count = payload[5]
        flag = payload[6]
        frame_crc32 = struct.unpack_from("<I", payload, 7)[0] if len(payload) >= 11 else 0
        pkg_num = struct.unpack_from("<H", payload, 11)[0] if len(payload) >= 13 else 0
        return {
            "type": "final",
            "frame_index": frame_index,
            "pkg_index": pkg_index,
            "chirp_count": chirp_count,
            "flag": flag,
            "frame_crc32": frame_crc32,
            "pkg_num": pkg_num,
        }
    else:
        # Normal data packet
        chirp_count = payload[5]
        col_count = payload[6]
        row_count = payload[7]
        data_valid_num = struct.unpack_from("<H", payload, 8)[0]
        pkg_num = struct.unpack_from("<H", payload, 10)[0]
        data = payload[12:]
        return {
            "type": "data",
            "frame_index": frame_index,
            "pkg_index": pkg_index,
            "block_shift": block_shift,
            "chirp_count": chirp_count,
            "col_count": col_count,
            "row_count": row_count,
            "data_valid_num": data_valid_num,
            "pkg_num": pkg_num,
            "data": data,
        }


def classify_data_transfer_frame(chirp_count: int, col_count: int, row_count: int, total_bytes: int) -> str:
    if chirp_count == 1 and col_count == 1 and row_count == 1 and total_bytes in (1024, 2048, 4096):
        return "profile256_i16_shifted_u32"
    if chirp_count == 0 and col_count == 1 and row_count == 4 and total_bytes >= 4096:
        return "adc_like_4x1024_u12_planes"
    return "unknown"


def summarize_data_transfer_frame(
    frame_kind: str,
    data: bytes,
    chirp_count: int,
    col_count: int,
    row_count: int,
) -> tuple[str, dict[str, Any]]:
    meta: dict[str, Any] = {
        "frame_kind": frame_kind,
        "total_bytes": len(data),
        "chirp_count": chirp_count,
        "col_count": col_count,
        "row_count": row_count,
    }
    if frame_kind == "profile256_i16_shifted_u32":
        usable = min(len(data) // 4, 256)
        values = np.frombuffer(data[: usable * 4], dtype="<u4").astype(np.int64) if usable else np.array([], dtype=np.int64)
        meta["u32_count"] = int(usable)
        if usable:
            meta["min"] = int(values.min())
            meta["max"] = int(values.max())
            meta["first16"] = values[:16].tolist()
            summary = (
                f"[1EFD] profile256 frame: {len(data)} bytes, {usable} u32, "
                f"min={meta['min']} max={meta['max']} first4={values[:4].tolist()}"
            )
        else:
            summary = f"[1EFD] profile256 frame: {len(data)} bytes, empty payload"
        return summary, meta
    if frame_kind == "adc_like_4x1024_u12_planes":
        usable = len(data) // 4
        values = np.frombuffer(data[: usable * 4], dtype="<u4").astype(np.int64) if usable else np.array([], dtype=np.int64)
        meta["u32_count"] = int(usable)
        if usable:
            meta["min"] = int(values.min())
            meta["max"] = int(values.max())
            meta["first16"] = values[:16].tolist()
            summary = (
                f"[1EFD] adc-like frame: {len(data)} bytes, {usable} u32, "
                f"min={meta['min']} max={meta['max']} first4={values[:4].tolist()}"
            )
        else:
            summary = f"[1EFD] adc-like frame: {len(data)} bytes, empty payload"
        return summary, meta
    preview = data[:32].hex(" ")
    meta["preview_hex"] = preview
    summary = (
        f"[1EFD] unknown frame: {len(data)} bytes, "
        f"shape=({chirp_count},{col_count},{row_count}) preview={preview}"
    )
    return summary, meta


def hexdump(data: bytes, width: int = 16) -> str:
    rows = []
    for offset in range(0, len(data), width):
        chunk = data[offset:offset + width]
        rows.append(f"{offset:04x}: {chunk.hex(' ')}")
    return "\n".join(rows)


def safe_label(text: str) -> str:
    return "".join(char if char.isalnum() or char in ("-", "_") else "_" for char in text)


def perception_subtype_name(subtype: int) -> str:
    return PERCEPTION_SUBTYPE_NAMES.get(subtype, f"unknown_subtype_{subtype}")


def decode_perception_1e61_entries(payload: bytes) -> tuple[int, list[dict[str, Any]]]:
    if len(payload) < PERCEPTION_1E61_HEADER_LEN:
        raise ValueError(f"payload too short: {len(payload)}")
    count = struct.unpack_from("<H", payload, 3)[0]
    subtype = struct.unpack_from("<I", payload, 65)[0]
    body = memoryview(payload)[PERCEPTION_1E61_HEADER_LEN:]
    size = PERCEPTION_POINT.size
    if len(body) != count * size:
        raise ValueError(f"0x1E61 declares {count} points but carries {len(body)} data bytes")
    if subtype not in PERCEPTION_SUBTYPE_NAMES:
        return subtype, [
            {"index": i, "raw_hex": body[i * size:(i + 1) * size].hex()}
            for i in range(count)
        ]
    return subtype, [
        {"index": i, "id": item_id, "x_m": x, "y_m": y, "z_m": z, "metric": metric}
        for i, (item_id, x, y, z, metric) in enumerate(PERCEPTION_POINT.iter_unpack(body))
    ]


def build_perception_csv(subtype: int, entries: list[dict[str, Any]]) -> str:
    if subtype in (0, 1, 2):
        lines = ["index,id,x_m,y_m,z_m,metric"]
        for item in entries:
            lines.append(
                f"{item['index']},{item['id']},{item['x_m']:.6f},"
                f"{item['y_m']:.6f},{item['z_m']:.6f},{item['metric']}"
            )
        return "\n".join(lines) + "\n"
    lines = ["index,raw_hex"]
    for item in entries:
        lines.append(f"{item['index']},{item['raw_hex']}")
    return "\n".join(lines) + "\n"


def format_perception_1e61(subtype: int, entries: list[dict[str, Any]], payload_len: int, dump_entries: int) -> str:
    subtype_name = perception_subtype_name(subtype)
    lines = [f"subtype={subtype}({subtype_name}) count={len(entries)} payload_len={payload_len}"]
    dds_hint = PERCEPTION_DDS_HINTS.get(subtype)
    if dds_hint is not None:
        lines.append(f"dds_hint={dds_hint}")
    limit = min(len(entries), dump_entries)
    for index in range(limit):
        if subtype == 0:
            lines.append(
                f"  [{index}] gnd id={entries[index]['id']} x={entries[index]['x_m']:.3f} "
                f"y={entries[index]['y_m']:.3f} z={entries[index]['z_m']:.3f} metric={entries[index]['metric']}"
            )
        elif subtype == 1:
            lines.append(
                f"  [{index}] wire id={entries[index]['id']} x={entries[index]['x_m']:.3f} "
                f"y={entries[index]['y_m']:.3f} z={entries[index]['z_m']:.3f} metric={entries[index]['metric']}"
            )
        elif subtype == 2:
            lines.append(
                f"  [{index}] pcla id={entries[index]['id']} x={entries[index]['x_m']:.3f} "
                f"y={entries[index]['y_m']:.3f} z={entries[index]['z_m']:.3f} metric={entries[index]['metric']}"
            )
        else:
            lines.append(f"  [{index}] raw={entries[index]['raw_hex']}")
    return "\n".join(lines)


def parse_perception_1e61(payload: bytes, dump_entries: int) -> str:
    try:
        subtype, entries = decode_perception_1e61_entries(payload)
    except ValueError as exc:
        return str(exc)
    return format_perception_1e61(subtype, entries, len(payload), dump_entries)


BLACKBOX_HEADER = struct.Struct("<3sHIIH4B")
BLACKBOX_POINT = np.dtype([
    ("azimuth_mrad", "<u2"), ("elevation_plus_tau_mrad", "<u2"), ("range_mm", "<u2"),
    ("metric", "<u2"), ("cfar", "<u2"), ("time_delta_us", "<u2"),
])


def decode_blackbox_00f0(payload: bytes) -> tuple[dict[str, int], np.ndarray]:
    if len(payload) < BLACKBOX_HEADER.size:
        raise ValueError("short 0x00F0 header")
    (tag, frame_id, time_us, sector_time_us, size, index, total,
     data_sum, header_sum) = BLACKBOX_HEADER.unpack_from(payload)
    if tag != b"\x03\x10\x07" or not 1 <= index <= total:
        raise ValueError("invalid 0x00F0 point fragment header")
    body = memoryview(payload)[BLACKBOX_HEADER.size:]
    if size != len(body) or size % BLACKBOX_POINT.itemsize:
        raise ValueError("invalid 0x00F0 point data length")
    if sum(payload[1:BLACKBOX_HEADER.size - 1]) % 256 != header_sum or sum(body) % 256 != data_sum:
        raise ValueError("invalid 0x00F0 fragment checksum")
    points = np.frombuffer(body, dtype=BLACKBOX_POINT)
    return {
        "frame_id": frame_id, "time_us": time_us, "sector_time_us": sector_time_us,
        "fragment": index, "fragments": total, "point_count": len(points),
    }, points


@dataclass
class AvoidSectorEntry:
    index: int
    azimuth_cdeg: int
    elevation_cdeg: int
    distance_cm: int

    @property
    def azimuth_deg(self) -> float:
        return self.azimuth_cdeg / 100.0

    @property
    def elevation_deg(self) -> float:
        return ((self.elevation_cdeg + 18000) % 36000 - 18000) / 100.0

    @property
    def distance_m(self) -> float:
        return self.distance_cm / 100.0

    @property
    def is_default(self) -> bool:
        return self.azimuth_cdeg == 9000 and self.elevation_cdeg == 0 and self.distance_cm == 10000


@dataclass
class AvoidanceResult:
    type_ver: tuple[int, int]
    status_flags: int
    pedex_warn_flag: int
    up_avoid_dis_cm: int
    btm_avoid_dis_cm: int
    sectors: list[AvoidSectorEntry]
    tail: bytes
    fusion_height_cm: int
    terrain_slope_cdeg: int
    height_confidence: int
    height_valid: bool
    ramp_and_sync: bool
    counter: int

    @property
    def btm_avoid_m(self) -> float:
        return self.btm_avoid_dis_cm / 100.0 if self.btm_avoid_dis_cm != 10000 else math.nan

    @property
    def up_avoid_m(self) -> float:
        return self.up_avoid_dis_cm / 100.0 if self.up_avoid_dis_cm != 10000 else math.nan

    @property
    def height_m(self) -> float:
        return self.fusion_height_cm / 100.0 if self.height_valid else math.nan

    def height_summary(self) -> str:
        if not self.height_valid:
            return "height=n/a"
        return (f"height={self.height_m:.2f}m slope={self.terrain_slope_cdeg / 100:.2f}° "
                f"conf={self.height_confidence}")

    def link_summary(self) -> str:
        return (f"rear_link={self.status_flags >> 1 & 1} bottom_link={self.status_flags >> 3 & 1} "
                f"ramp_and_sync={int(self.ramp_and_sync)}")

    @property
    def active_sectors(self) -> list[AvoidSectorEntry]:
        return [s for s in self.sectors if not s.is_default]


def distance_text(meters: float) -> str:
    return f"{meters:.2f}m" if math.isfinite(meters) else "n/a"


def decode_avoidance_result(payload: bytes) -> AvoidanceResult:
    if len(payload) != 116:
        raise ValueError(f"unexpected avoidance payload len: {len(payload)}")
    type_byte, version, flags, warning, up, bottom, count = struct.unpack_from("<4BHHB", payload)
    if count != 16:
        raise ValueError(f"unexpected sector count: {count}")
    sectors = [
        AvoidSectorEntry(i, *entry)
        for i, entry in enumerate(struct.iter_unpack("<HHh", payload[9:105]))
    ]
    height, slope, confidence, valid = struct.unpack_from("<HhBB", payload, 105)
    return AvoidanceResult(
        type_ver=(type_byte, version),
        status_flags=flags,
        pedex_warn_flag=warning,
        up_avoid_dis_cm=up,
        btm_avoid_dis_cm=bottom,
        sectors=sectors,
        tail=payload[105:],
        fusion_height_cm=height,
        terrain_slope_cdeg=slope,
        height_confidence=confidence,
        height_valid=bool(valid),
        ramp_and_sync=bool(payload[111] & 1),
        counter=payload[115],
    )


def format_avoidance_result(ar: AvoidanceResult) -> str:
    active = ar.active_sectors
    lines = [
        f"type={ar.type_ver[0]} ver={ar.type_ver[1]} flags=0x{ar.status_flags:02X} "
        f"{ar.link_summary()} warn=0x{ar.pedex_warn_flag:02X} counter={ar.counter} "
        f"btm={distance_text(ar.btm_avoid_m)} up={distance_text(ar.up_avoid_m)} "
        f"{ar.height_summary()} active_sectors={len(active)}/16 tail={ar.tail.hex()}"
    ]
    for s in active:
        lines.append(
            f"  sector[{s.index}] az={s.azimuth_deg:.2f}° el={s.elevation_deg:.2f}° "
            f"dist={s.distance_m:.2f}m"
        )
    return "\n".join(lines)


class LivePlotter:
    def __init__(self, config: ClientConfig) -> None:
        try:
            import matplotlib
            import matplotlib.pyplot as plt
        except Exception as exc:  # pragma: no cover - optional runtime dependency
            raise RuntimeError(f"matplotlib unavailable: {exc}") from exc
        self.plt = plt
        self.range_m = max(config.plot_range_m, 1.0)
        self.history_sec = max(config.plot_history_sec, 0.5)
        self.refresh_interval = 1.0 / max(config.plot_refresh_hz, 1.0)
        self.last_redraw = 0.0
        self.arrival_times: deque[float] = deque(maxlen=240)
        self.total_frames: Counter[int] = Counter()
        self.ground_range = min(self.range_m, 15.0)
        self.ground_window_sec = max(0.1, float(config.plot_ground_window_sec))
        self.show_near = False
        self.show_overlay = True
        self.expand_lower = False
        self.angle_failure_at = -math.inf
        self.raw_frame: Optional[dict[str, Any]] = None
        self.near_frames: deque[tuple[float, np.ndarray]] = deque()
        self.ground_frames: deque[dict[str, Any]] = deque()  # pruned by time
        self.wire_frames: deque[dict[str, Any]] = deque(maxlen=1)  # latest only
        self.pcla_frames: deque[dict[str, Any]] = deque(maxlen=1)
        self.wire_window_sec = max(0.1, float(config.plot_wire_window_sec))
        self.terrain = (config.plot_terrain or "generic").lower()
        self.status_history: deque[tuple[float, int, AvoidanceResult]] = deque()
        self.last_seq: Optional[int] = None
        self.last_update_wall: float = 0.0
        self.rti_mode = config.rti_mode
        self.rti_history_len = max(config.rti_history, 10)
        self.rti_buf: Optional[np.ndarray] = None  # shape (rti_history_len, 256), dB values
        self.rti_row_idx = 0
        self.rti_frame_count = 0
        self.rti_fps_times: deque[float] = deque(maxlen=120)
        if self.rti_mode:
            self.fig = plt.figure(figsize=(11, 6))
            grid = self.fig.add_gridspec(2, 2, height_ratios=[3.0, 1.0],
                                         width_ratios=[3.0, 1.0],
                                         hspace=0.25, wspace=0.20,
                                         left=0.06, right=0.98,
                                         top=0.93, bottom=0.09)
            self.ax_waterfall = self.fig.add_subplot(grid[0, :])
            self.ax_spectrum = self.fig.add_subplot(grid[1, 0])
            self.ax_info = self.fig.add_subplot(grid[1, 1])
        else:
            self.fig = plt.figure(figsize=(14.6, 9.3))
            self._setup_view()
            if self.fig.canvas.supports_blit:
                self.fig.canvas.mpl_connect("draw_event", self._cache_background)
        manager = getattr(self.fig.canvas, "manager", None)
        backend_name = matplotlib.get_backend().lower()
        if backend_name in {
            "agg",
            "pdf",
            "ps",
            "svg",
            "template",
            "module://matplotlib_inline.backend_inline",
        } or type(self.fig.canvas).__name__ == "FigureCanvasAgg":
            plt.close(self.fig)
            raise RuntimeError(
                "matplotlib is using a non-interactive backend "
                f"({matplotlib.get_backend()!r}). This environment cannot show a live plot window. "
                "Run under a desktop/X11 session and select an interactive backend such as TkAgg/QtAgg, "
                "or keep using --capture-dir for offline analysis."
            )
        if manager is not None and hasattr(manager, "set_window_title"):
            manager.set_window_title("Radar RTI Waterfall" if self.rti_mode else "Radar Live Plot")

        self.fig.canvas.mpl_connect("key_press_event", self._on_key)
        self.fig.show()
        self._redraw(force=True)

    def _setup_view(self) -> None:
        from matplotlib.colors import LinearSegmentedColormap, Normalize
        from matplotlib.patches import Wedge
        from matplotlib.ticker import AutoMinorLocator, MaxNLocator

        self.fig.clear()
        self.raw_range = 2.0 if self.show_near else self.range_m
        top = self.fig.add_gridspec(1, 3, left=0.035, right=0.965, bottom=0.505, top=0.886, wspace=0.15)
        self.ax_raw, self.ax_candidates, self.ax_tracks = top.subplots()
        counts, notes, stats = [], [], []
        for ax, radius, title, color in (
            (self.ax_raw, self.raw_range, "Raw returns", "#2573b1"),
            (self.ax_candidates, self.range_m, "Candidates + Wire" if self.show_overlay else "Candidates", "#008473"),
            (self.ax_tracks, self.range_m, "Wire tracks", "#a34c18"),
        ):
            ax.set(xlim=(radius, -radius), ylim=(-radius, radius), aspect="equal")
            for axis in (ax.xaxis, ax.yaxis):
                axis.set_major_locator(MaxNLocator(nbins=8, steps=[1, 2, 5, 10], symmetric=True))
                axis.set_minor_locator(AutoMinorLocator(2))
            ax.grid(True, which="minor", color="#edf2f6", linewidth=0.55)
            ax.axhline(0, color="#abc2d4", lw=0.8)
            ax.axvline(0, color="#abc2d4", lw=0.8)
            ax.plot(0, 0, "^", color="#16324a", markersize=6)
            bounds = ax.get_position(original=True)
            ax.text(bounds.x0, 0.963, title, transform=self.fig.transFigure, fontsize=12,
                    weight="bold", color="#16324a", va="center")
            counts.append(ax.text(bounds.x1, 0.963, "", transform=self.fig.transFigure, ha="right",
                                  va="center", color=color, fontsize=11))
            notes.append(ax.text(bounds.x0, 0.927, "", transform=self.fig.transFigure, va="center",
                                 color="#526d80", fontsize=9))
            stats.append(ax.text(bounds.x0 + bounds.width / 2, 0.452, "", transform=self.fig.transFigure,
                                 ha="center", va="center", fontsize=9, color="#36546b", linespacing=1.25))
            for r in (radius / 2, radius):
                ax.add_patch(self.plt.Circle((0, 0), r, fill=False, color="#adc4d4", lw=0.9))
            ax.text(0.98, 0.02, f"R < {radius:g} m", transform=ax.transAxes,
                    ha="right", va="bottom", color="#526d80", fontsize=8)

        self.raw_count, self.candidate_count, self.track_count = counts
        self.raw_note, self.candidate_note, self.track_note = notes
        self.raw_stats, self.candidate_stats, self.track_stats = stats
        self.near_note = self.ax_raw.text(self.ax_raw.get_position(original=True).x1, 0.927, "",
                                          transform=self.fig.transFigure, ha="right", va="center",
                                          color="#b84c00", fontsize=9)
        status_y = 0.951 if self.expand_lower else 0.402
        self.sync_note = self.fig.text(0.035, status_y, "", va="center", fontsize=9, weight="bold")
        self.report_note = self.fig.text(0.5, status_y, "", ha="center", va="center", fontsize=9, color="#16324a")
        self.fig.text(0.965, status_y, "▲ Forward   ·   +y left   ·   metres",
                      ha="right", va="center", fontsize=9, color="#526d80")
        self.raw_dots = self.ax_raw.scatter([], [], s=17, color="#2573b1", alpha=0.78, lw=0)
        self.near_dots = self.ax_raw.scatter([], [], s=32, color="#ce5600", lw=0, zorder=3)
        self.candidate_dots = self.ax_candidates.scatter([], [], lw=0, alpha=0.9)
        self.overlay_tracks = self.ax_candidates.scatter([], [], facecolors="none", edgecolors="#142f49",
                                                        lw=1.2, zorder=3, visible=self.show_overlay)
        self.track_dots = self.ax_tracks.scatter([], [], facecolors="none", lw=1.5, zorder=3)
        self.sectors = []
        for i in range(16):
            start = 90 + 22.5 * i
            wedge = Wedge((0, 0), 0, start, start + 22.5, alpha=0.28, lw=0, zorder=0.5)
            self.sectors.append(self.ax_tracks.add_patch(wedge))

        lower = self.fig.add_gridspec(1, 5, left=0.035, right=0.965, bottom=0.104, top=0.339,
                                      width_ratios=(1, 1.17, 1.9, 1.24, 1.32), wspace=0.24)
        panels = lower.subplots()
        self.ax_near, self.ax_range, self.ax_side, self.ax_ground, self.ax_height = panels
        if self.expand_lower:
            for ax in self.fig.axes:
                ax.set_visible(ax in (self.ax_side, self.ax_ground))
            self.ax_side.set_position([0.048, 0.159, 0.455, 0.70])
            self.ax_ground.set_position([0.545, 0.159, 0.43, 0.70])
        titles = ("Near · 0.5 s", "Near range (m)", "Side view · z (m)", f"Ground · {self.ground_window_sec:g} s", "")
        for ax, title in zip(panels, titles):
            ax.set_title(title, loc="left", fontsize=10, color="#16324a", weight="bold", pad=5)
        for ax in self.fig.axes:
            ax.tick_params(which="both", labelsize=8, length=0, colors="#526d80")
            ax.spines[:].set_visible(False)
            ax.grid(True, color="#e2eaf0", linewidth=0.7)
            ax.set_axisbelow(True)
        for ax, radius in ((self.ax_near, 2), (self.ax_ground, self.ground_range)):
            ax.set(xlim=(radius, -radius), ylim=(-radius, radius), aspect="equal")
            ax.set_xticks([radius, 0, -radius])
            ax.set_yticks([-radius, 0, radius])
            ax.plot(0, 0, "^", color="#16324a", markersize=5)
        self.near_history = self.ax_near.scatter([], [], s=16, color="#ce5600", lw=0)
        self.ax_range.set(xlim=(-self.history_sec, 0), ylim=(0, 2))
        self.range_history = self.ax_range.scatter([], [], s=6, color="#ce5600", alpha=0.65, lw=0)

        self.ax_side.set(xlim=(-0.025 * self.range_m, self.range_m), ylim=(-5, 5))
        self.ax_side.axhline(0, color="#b4c6d2", lw=0.8)
        self.side_ground = self.ax_side.scatter([], [], color="#94a3b8", s=10, lw=0)
        self.side_candidates = self.ax_side.scatter([], [], lw=0, alpha=0.8)
        self.side_tracks = self.ax_side.scatter([], [], facecolors="none", lw=1.4, zorder=3)

        rng = self.ground_range
        self.density = self.ax_ground.imshow(np.zeros((48, 48)), origin="lower", cmap="Blues",
                                             extent=(-rng, rng, -rng, rng), interpolation="nearest")
        self.stable_dots = self.ax_ground.scatter([], [], facecolors="none", edgecolors="#00a0aa", s=52)
        self.ax_height.set_xlim(-self.history_sec, 0)
        self.ax_height.yaxis.set_major_locator(MaxNLocator(nbins=5))
        self.vertical_lines = [
            self.ax_height.plot([], [], ".-", color=color, ms=3, lw=1.2, label=label)[0]
            for label, color in (("Up", "#2573b1"), ("Down", "#bf4a53"), ("Height", "#008473"))
        ]
        self.ax_height.legend(loc="lower center", bbox_to_anchor=(0.5, 1), ncol=3, fontsize=8,
                              handlelength=1, columnspacing=0.7, borderaxespad=0, frameon=False)
        for ax in (self.ax_range, self.ax_height):
            ax.set_xlabel("Time (s)", fontsize=8, color="#526d80")
        self.ax_side.set_xlabel("Horizontal range (m)", fontsize=8, color="#526d80")

        controls = "[v] Return to all plots" if self.expand_lower else "[n] Near    [w] Wire overlay    [v] Side + ground"
        self.fig.text(0.035, 0.018, f"{controls}    [t] {self.terrain}", color="#526d80", fontsize=9)
        self.fig.text(0.965, 0.018, "Large dots ≥ 90% of cluster peak   ·   Rings by log strength",
                      color="#526d80", fontsize=9, ha="right")
        if self.terrain in ("generic", "mountain"):
            cmap = LinearSegmentedColormap.from_list("height", [(0, "#2054ca"), (0.4, "#008477"), (1, "#c54426")])
            self.height_scale = self.plt.cm.ScalarMappable(norm=Normalize(-2, 3), cmap=cmap)
            scale = self.fig.add_axes([0.433, 0.034, 0.134, 0.009])
            self.fig.colorbar(self.height_scale, cax=scale, orientation="horizontal", ticks=[-2, 0, 3])
            scale.tick_params(length=0, labelsize=8, pad=2)
            self.fig.text(0.42, 0.02, "z (m)", ha="right", fontsize=9, color="#526d80")
        else:
            self.fig.text(0.45, 0.018, f"Terrain · {self.terrain}", ha="center", fontsize=9, color="#526d80")

        self._background = None
        self._dynamic = (
            *counts, *notes, *stats, self.near_note, self.report_note, self.sync_note, *self.sectors,
            self.raw_dots, self.near_dots, self.candidate_dots, self.overlay_tracks, self.track_dots,
            self.near_history, self.range_history, self.side_ground, self.side_candidates, self.side_tracks,
            self.density, *self.ax_ground.lines, self.stable_dots, self.ax_height.yaxis, *self.vertical_lines,
        )
        for artist in self._dynamic:
            artist.set_animated(self.fig.canvas.supports_blit)

    def _cache_background(self, event) -> None:
        if event.canvas.is_saving():
            self._background = None
            return
        self._background = event.canvas.copy_from_bbox(self.fig.bbox)
        self._draw_live_artists()

    def _draw_live_artists(self) -> None:
        for artist in self._dynamic:
            if artist.axes is None or artist.axes.get_visible():
                self.fig.draw_artist(artist)

    def _on_key(self, event) -> None:
        if self.rti_mode:
            return
        if event.key == "n":
            self.show_near = not self.show_near
        elif event.key == "w":
            self.show_overlay = not self.show_overlay
        elif event.key == "v":
            self.expand_lower = not self.expand_lower
        elif event.key == "t":
            modes = ("generic", "ground", "mountain", "fruiter")
            self.terrain = modes[(modes.index(self.terrain) + 1) % len(modes)]
        else:
            return
        self._setup_view()
        self._redraw(force=True)

    def is_alive(self) -> bool:
        return self.plt.fignum_exists(self.fig.number)

    def poll(self) -> None:
        self._redraw(force=False)
        self.fig.canvas.start_event_loop(0.01)

    def update_perception(self, now: float, seq: int, subtype: int,
                          entries: list[dict[str, Any]], time_us: int, sync_flags: int = 0) -> None:
        self.arrival_times.append(now)
        self.angle_failure_at = now if sync_flags & 0x08 else -math.inf
        self.total_frames[subtype] += 1
        self.last_seq = seq
        self.last_update_wall = time.time()
        if subtype == 0:
            ground = [(e["x_m"], e["y_m"], e["z_m"]) for e in entries if -10 <= e["z_m"] <= 1]
            r = self.ground_range
            self.ground_frames.append({
                "t": now, "total": len(entries), "points": ground,
                "xy": [(x, y) for x, y, _ in ground if -r <= x < r and -r <= y < r],
            })
        elif subtype in (1, 2):
            frames = self.wire_frames if subtype == 1 else self.pcla_frames
            frames.append({
                "t": now, "seq": seq, "time_us": time_us,
                "points": [
                    (e["x_m"], e["y_m"], e["z_m"], e["metric"], e["id"])
                    for e in entries
                ],
            })

    def update_raw(self, now: float, meta: dict[str, int], points: np.ndarray) -> None:
        self.raw_frame = {**meta, "t": now, "points": points}
        self.near_frames.append((now, points[points["range_mm"] < 2000]))

    def update_v1_status(self, now: float, msg_id: int, result: AvoidanceResult) -> None:
        self.status_history.append((now, msg_id, result))

    def update_rti(self, now: float, magnitudes: np.ndarray) -> None:
        """Add a new 256-bin magnitude spectrum row to the RTI waterfall."""
        if self.rti_buf is None:
            self.rti_buf = np.full((self.rti_history_len, len(magnitudes)), -60.0, dtype=np.float64)
        # Convert to dB (20*log10), clamp floor
        with np.errstate(divide="ignore", invalid="ignore"):
            db = 20.0 * np.log10(np.maximum(magnitudes, 1e-12))
        row_len = min(len(db), self.rti_buf.shape[1])
        self.rti_buf[self.rti_row_idx % self.rti_history_len, :row_len] = db[:row_len]
        self.rti_row_idx += 1
        self.rti_frame_count += 1
        self.rti_fps_times.append(now)
        self.last_update_wall = time.time()

    def _rti_fps(self) -> float:
        if len(self.rti_fps_times) < 2:
            return 0.0
        span = self.rti_fps_times[-1] - self.rti_fps_times[0]
        return (len(self.rti_fps_times) - 1) / span if span > 0 else 0.0

    def _prune_history(self, now: float) -> None:
        for subtype, frames in enumerate((self.ground_frames, self.wire_frames, self.pcla_frames)):
            window = self.ground_window_sec if subtype == 0 else self.wire_window_sec
            while frames and frames[0]["t"] < now - window:
                frames.popleft()
        while self.arrival_times and self.arrival_times[0] < now - self.history_sec:
            self.arrival_times.popleft()
        for queue in (self.status_history, self.near_frames):
            while queue and queue[0][0] < now - self.history_sec:
                queue.popleft()

    def _frame_rate(self) -> float:
        if len(self.arrival_times) < 2:
            return 0.0
        span = self.arrival_times[-1] - self.arrival_times[0]
        if span <= 0.0:
            return 0.0
        return (len(self.arrival_times) - 1) / span

    def _urgency_color(self, dist_m: float) -> str:
        """Map obstacle distance → urgency-ramp color (FC mental model:
        close = must-brake-now, far = safe). Gray means "no obstacle /
        default sector"."""
        if dist_m >= self.range_m:
            return "#999999"              # default / saturated "no obstacle"
        frac = dist_m / max(self.range_m, 1e-6)
        if frac < 0.33:
            return "#e63946"              # red: close, brake
        if frac < 0.66:
            return "#f4a261"              # orange: caution
        return "#2a9d8f"                  # teal: far, safe

    def _terrain_point_color(self, z: float) -> Optional[str]:
        """Categorical color for a point's z under the active terrain mode.
        Returns None when the terrain is 'generic' (caller should use the
        coolwarm z colormap instead)."""
        t = self.terrain
        if t == "ground":
            # z≈0 is aircraft level; ground points are typically below the
            # drone by 1-2 m so z<-0.3 is "ground", everything above is a
            # potential above-ground obstacle.
            return "#9aa0a6" if z < -0.3 else "#e63946"
        if t == "fruiter":
            # T40 spraying over fruit trees: canopy at roughly aircraft
            # level, ground 1-3 m below, obstacles (wires/poles) above.
            if z < -2.0:
                return "#9aa0a6"          # ground (not a threat)
            if z < 2.0:
                return "#2a9d8f"          # canopy — spray target / work zone
            return "#e63946"              # obstacle above canopy
        # 'mountain' and 'generic' → caller uses coolwarm cmap
        return None

    def _point_colors(self, heights: list[float]) -> Any:
        if self.terrain in ("generic", "mountain"):
            return self.height_scale.to_rgba(heights)
        return [self._terrain_point_color(z) for z in heights]

    @staticmethod
    def _view_stats(points: list) -> str:
        if not points:
            return "View  z  —\nView strength —"
        z, power = zip(*(p[2:4] for p in points))
        return (f"View  z  {min(z):+.2f} to {max(z):+.2f} m   ·   med {np.median(z):+.2f}\n"
                f"View strength {min(power)}–{max(power)}")

    def _plot_candidates(self, pcla: Optional[dict]) -> None:
        points = pcla["points"] if pcla else []
        peaks = {}
        for _, _, _, power, cluster in points:
            peaks[cluster] = max(peaks.get(cluster, 0), power)
        visible = [p for p in points if math.hypot(*p[:3]) < self.range_m]
        strong = [power >= 0.9 * peaks[cluster] for _, _, _, power, cluster in visible]
        colors = self._point_colors([p[2] for p in visible])
        sizes = np.where(strong, 33, 8)
        self.candidate_dots.set_offsets([(p[1], p[0]) for p in visible] or np.empty((0, 2)))
        self.candidate_dots.set_sizes(sizes)
        self.candidate_dots.set_facecolors(colors)
        self.side_candidates.set_offsets([(math.hypot(*p[:2]), p[2]) for p in visible] or np.empty((0, 2)))
        self.side_candidates.set_sizes(sizes * 0.6)
        self.side_candidates.set_facecolors(colors)
        if pcla:
            count = "1 candidate" if len(visible) == 1 else f"{len(visible)} candidates"
            clusters = len({p[4] for p in visible})
            note = f"PCLA · View {clusters}/{len(peaks)} clusters · {sum(strong)} strong"
            self.candidate_stats.set_text(f"{self._view_stats(visible)} · {len(points)} in packet")
        else:
            count = "No update" if self.total_frames[2] else "Waiting"
            note = "PCLA"
            self.candidate_stats.set_text("")
        self.candidate_count.set_text(count)
        self.candidate_note.set_text(note)

    @staticmethod
    def _wire_sizes(metrics: list[int]) -> np.ndarray:
        return np.interp(np.log(np.maximum(metrics, 1)), np.log([200, 16_000]), [22, 167])

    def _plot_tracks(self, now: float) -> None:
        packet = self.wire_frames[-1] if self.wire_frames else None
        tracks = packet["points"] if packet else []
        in_range = [p for p in tracks if math.hypot(*p[:3]) < self.range_m]
        visible = [p for p in in_range if p[4] not in (1066, 1067)]
        offsets = [(p[1], p[0]) for p in visible] or np.empty((0, 2))
        sizes = self._wire_sizes([p[3] for p in visible])
        self.track_dots.set_offsets(offsets)
        self.track_dots.set_edgecolors(self._point_colors([p[2] for p in visible]))
        self.track_dots.set_sizes(sizes)
        self.overlay_tracks.set_offsets(offsets)
        self.overlay_tracks.set_sizes(sizes * 0.65)
        self.side_tracks.set_offsets([(math.hypot(*p[:2]), p[2]) for p in in_range] or np.empty((0, 2)))
        self.side_tracks.set_edgecolors(self._point_colors([p[2] for p in in_range]))
        self.side_tracks.set_sizes(self._wire_sizes([p[3] for p in in_range]) * 0.65)

        if packet:
            count = f"{len(visible)} in range"
            vertical = sum(p[4] in (1066, 1067) for p in tracks)
            note = f'Can persist · Packet {now - packet["t"]:.2f}s old · {len(tracks)} ({vertical} vert)'
            nearest = min((math.hypot(*p[:3]) for p in visible), default=math.nan)
            self.track_stats.set_text(f"{self._view_stats(visible)} · nearest {distance_text(nearest)}")
        else:
            count = "No update" if self.total_frames[1] else "Waiting"
            note = "Tracks can persist"
            self.track_stats.set_text("")
        self.track_count.set_text(count)
        self.track_note.set_text(note)

    def _plot_avoidance(self, now: float) -> None:
        history = self.status_history
        fresh = bool(history) and now - history[-1][0] <= self.wire_window_sec
        if now - self.angle_failure_at <= self.wire_window_sec:
            sync, color = "FAILED", "#b73922"
        elif fresh and history[-1][2].ramp_and_sync:
            sync, color = "radar OK", "#007669"
        else:
            sync, color = "unconfirmed", "#975600"
        self.sync_note.set_text(f"Angle sync   {sync}")
        self.sync_note.set_color(color)
        for wedge in self.sectors:
            wedge.set_visible(False)
        if fresh:
            received, msg_id, report = history[-1]
            active = report.active_sectors
            self.report_note.set_text(
                f"{msg_id:04X}   ·   {(now - received) * 1000:.0f} ms ago       Sectors  {len(active)}/16       "
                f"Up  {distance_text(report.up_avoid_m)}       Down  {distance_text(report.btm_avoid_m)}       "
                f"Height  {distance_text(report.height_m)}"
            )
            for sector in active:
                radius = sector.distance_m * math.cos(math.radians(sector.elevation_deg))
                if radius > 0:
                    wedge = self.sectors[sector.index]
                    wedge.set_radius(min(radius, self.range_m))
                    wedge.set_color(self._urgency_color(sector.distance_m))
                    wedge.set_visible(True)
        else:
            self.report_note.set_text("Waiting for avoidance report")

        times = [t - now for t, _, _ in history]
        for line, field in zip(self.vertical_lines, ("up_avoid_m", "btm_avoid_m", "height_m")):
            line.set_data(times, [getattr(r, field) for _, _, r in history])
        self.ax_height.relim()
        self.ax_height.autoscale_view(scalex=False)

    def _plot_ground(self) -> None:
        last = self.ground_frames[-1] if self.ground_frames else None
        ground = last["points"] if last else []
        self.side_ground.set_offsets([(math.hypot(x, y), z) for x, y, z in ground] or np.empty((0, 2)))
        grid = np.zeros((48, 48))
        rng = self.ground_range
        hits = Counter()
        for frame in self.ground_frames:
            if frame["xy"]:
                xs, ys = zip(*frame["xy"])
                age = last["t"] - frame["t"]
                hist, _, _ = np.histogram2d(xs, ys, bins=48, range=[(-rng, rng)] * 2)
                grid += hist * max(0.3, 1.0 - age / self.ground_window_sec)
                hits.update({(math.floor(y * 2), math.floor(x * 2)) for x, y in frame["xy"]})
        self.density.set_data(np.log1p(grid))
        self.density.set_clim(0, max(0.5, np.log1p(grid.max())))
        # Count each 0.5 m cell once per scan, including empty scans in the denominator.
        threshold = max(2, math.ceil(len(self.ground_frames) / 10))
        stable = [(by / 2 + 0.25, bx / 2 + 0.25) for (by, bx), n in hits.items() if n >= threshold]
        self.stable_dots.set_offsets(stable or np.empty((0, 2)))
        count = f'{len(last["xy"])}/{last["total"]}' if last else "—"
        self.raw_stats.set_text(
            f"1E61 #{self.last_seq or 0}  ·  {self._frame_rate():.1f} Hz\n"
            f"Ground   {count}   ·   {len(stable)} stable"
        )

    def _plot_near_history(self, now: float) -> None:
        if self.near_frames:
            times, frames = zip(*self.near_frames)
            age = now - np.repeat(times, [len(f) for f in frames])
            points = np.concatenate(frames)
            self.range_history.set_offsets(np.column_stack((-age, points["range_mm"] * 0.001)))
            recent = age <= 0.5
            self.near_history.set_offsets(self._side_offsets(points[recent]))
            if recent.any():
                self.near_history.set_alpha(1 - 1.6 * age[recent])
        else:
            self.range_history.set_offsets(np.empty((0, 2)))
            self.near_history.set_offsets(np.empty((0, 2)))

    @staticmethod
    def _side_offsets(points: np.ndarray) -> np.ndarray:
        # Antenna-centred, with the RD2484R's 180° mounting yaw.
        az = (points["azimuth_mrad"] + 0.5) * 0.001
        el = (points["elevation_plus_tau_mrad"] + 0.5) * 0.001 - math.tau
        horizontal = points["range_mm"] * 0.001 * np.cos(el)
        return np.column_stack((-horizontal * np.sin(az), -horizontal * np.cos(az)))

    def _redraw_scan(self, now: float, force: bool) -> None:
        raw = self.raw_frame
        if raw and now - raw["t"] > self.wire_window_sec:
            raw = None
        pcla = self.pcla_frames[-1] if self.pcla_frames else None
        unpaired = False
        if raw and pcla:
            # At 900 rpm PCLA lag reached 44.7 ms, with at least 61 ms between scans.
            lag_us = (pcla["time_us"] - raw["time_us"]) & 0xFFFFFFFF
            unpaired = lag_us >= 55_000
            if unpaired and not force:
                # Bound the wait even if a new packet arrives on every poll.
                due = self.last_redraw + self.refresh_interval
                if now < min(due, max(raw["t"], pcla["t"])) + 0.05:
                    return

        self.last_redraw = now
        empty = np.empty((0, 2))
        if raw:
            points = raw["points"]
            visible = points[points["range_mm"] < self.raw_range * 1000]
            near = visible["range_mm"] < 2000
            xy = self._side_offsets(visible)
            self.raw_dots.set_offsets(xy[~near])
            self.near_dots.set_offsets(xy[near])
            raw_count = f"{len(visible)} in range"
            note = f'00F0  ·  #{raw["frame_id"]}'
            if raw["fragments"] > 1:
                note += f'  ({raw["fragment"]}/{raw["fragments"]})'
            if unpaired:
                note += "  ·  PCLA unpaired"
            self.raw_note.set_text(note)
            self.near_note.set_text(f"{near.sum()} below 2 m" if not self.show_near else "")
        else:
            self.raw_dots.set_offsets(empty)
            self.near_dots.set_offsets(empty)
            raw_count = "No update" if self.raw_frame else "Waiting"
            self.raw_note.set_text("00F0")
            self.near_note.set_text("")
        self.raw_count.set_text(raw_count)

        self._plot_candidates(pcla)
        self._plot_tracks(now)
        self._plot_avoidance(now)
        self._plot_ground()
        self._plot_near_history(now)
        canvas = self.fig.canvas
        if self._background is None:
            canvas.draw_idle()
        else:
            canvas.restore_region(self._background)
            self._draw_live_artists()
            canvas.blit(self.fig.bbox)

    def _redraw_rti(self, now: float) -> None:
        self.ax_waterfall.clear()
        self.ax_spectrum.clear()
        self.ax_info.clear()

        if self.rti_buf is not None and self.rti_row_idx > 0:
            n_rows = min(self.rti_row_idx, self.rti_history_len)
            # Build ordered waterfall: oldest at top, newest at bottom
            if self.rti_row_idx <= self.rti_history_len:
                img = self.rti_buf[:n_rows, :]
            else:
                idx = self.rti_row_idx % self.rti_history_len
                img = np.concatenate([self.rti_buf[idx:, :], self.rti_buf[:idx, :]], axis=0)

            # Range axis: 256 bins, ~0.75m/bin at 200MHz BW
            n_bins = img.shape[1]
            self.ax_waterfall.imshow(
                img, aspect="auto", origin="upper",
                extent=[0, n_bins, n_rows, 0],
                cmap="viridis", vmin=-40, vmax=60,
                interpolation="nearest",
            )
            self.ax_waterfall.set_title(f"RTI Waterfall ({n_rows} frames)")
            self.ax_waterfall.set_xlabel("Range Bin")
            self.ax_waterfall.set_ylabel("Frame (newest at bottom)")

            # Latest spectrum line plot
            latest_idx = (self.rti_row_idx - 1) % self.rti_history_len
            latest_row = self.rti_buf[latest_idx, :]
            self.ax_spectrum.plot(np.arange(n_bins), latest_row, color="#2a9d8f", linewidth=0.8)
            self.ax_spectrum.set_title("Latest 1D Range Spectrum (dB)")
            self.ax_spectrum.set_xlabel("Range Bin")
            self.ax_spectrum.set_ylabel("Magnitude (dB)")
            self.ax_spectrum.set_xlim(0, n_bins)
            self.ax_spectrum.grid(True, alpha=0.3)
        else:
            self.ax_waterfall.text(0.5, 0.5, "Waiting for 0x1EFD data transfer frames...",
                                   ha="center", va="center", transform=self.ax_waterfall.transAxes)
            self.ax_spectrum.text(0.5, 0.5, "No data yet", ha="center", va="center",
                                  transform=self.ax_spectrum.transAxes)

        # Info panel
        info_lines = [
            f"RTI frames: {self.rti_frame_count}",
            f"RTI fps: {self._rti_fps():.1f}",
            f"history depth: {self.rti_history_len}",
            f"bins: 256 (FFT magnitude)",
        ]
        if self.last_update_wall:
            info_lines.append(
                f"last update: {datetime.fromtimestamp(self.last_update_wall).strftime('%H:%M:%S.%f')[:-3]}"
            )
        self.ax_info.axis("off")
        self.ax_info.set_title("RTI Info")
        self.ax_info.text(0.02, 0.98, "\n".join(info_lines), va="top", ha="left", family="monospace")
        self.fig.canvas.draw_idle()

    def _redraw(self, force: bool) -> None:
        now = time.monotonic()
        if not force and now - self.last_redraw < self.refresh_interval:
            return
        self._prune_history(now)
        if self.rti_mode:
            self.last_redraw = now
            self._redraw_rti(now)
        else:
            self._redraw_scan(now, force)


class RadarClient:
    def __init__(self, config: ClientConfig) -> None:
        self.config = config
        try:
            self.capture_root = self._init_capture_root(config.capture_dir)
        except OSError as exc:
            if not config.sim_recorder:
                raise
            print(f"[warn] capture disabled: {exc}")
            self.capture_root = None
        self.plotter = self._init_plotter(config)
        self._plot_updates = deque(maxlen=256)
        self._reported_angle_sync_failure = False
        self.running = True
        self.start_monotonic = time.monotonic()
        self.control_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.v2_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        for sock, port in ((self.control_sock, config.control_local_port), (self.v2_sock, config.v2_local_port)):
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 512 * 1024)
            sock.bind((config.local_ip, port))
            sock.setblocking(False)
        self.v1_seq = 0
        self.time_sync_counter = 0
        self.data_transfer = DataTransferState()
        # FC-bridge / ESC-sim state
        self.can_device = None
        self.can_parser = None
        self._can_raw_log_fh = None
        self._can_duml_log_fh = None
        if config.can_bridge:
            # Lazy import — only pay the dependency cost when bridging.
            from duml_can_tool import SocketCANDevice, DumlStreamParser
            self.can_device = SocketCANDevice(
                config.can_bridge, listen_ids=[config.can_rx_id]
            )
            self.can_parser = DumlStreamParser()
            print(
                f"[cfg] can_bridge=on iface={config.can_bridge} "
                f"tx=0x{config.can_tx_id:03X} rx=0x{config.can_rx_id:03X}"
            )
            # If the user gave --capture-dir, also tee every bridged CAN
            # frame (raw 8B chunks) AND every reassembled DUML frame to
            # disk. raw_can.log is candump-compatible so `canplayer` can
            # replay it verbatim; duml.jsonl is one-line-per-frame JSON
            # keyed by direction/can_id/cmd_set/cmd_id for easy replay
            # from Python when writing the pure-sim server later.
            if self.capture_root is not None:
                raw_path = self.capture_root / "can" / "raw_can.log"
                duml_path = self.capture_root / "can" / "duml.jsonl"
                self._can_raw_log_fh = raw_path.open("a", buffering=1)
                self._can_duml_log_fh = duml_path.open("a", buffering=1)
                print(
                    f"[cfg] can_log=on raw={raw_path} duml={duml_path}"
                )
        now = time.monotonic()
        self.tasks = [
            PeriodicTask("flight_pos", 1.0 / config.pos_hz, self._build_flight_pos_payload, 0x1E21, now),
            PeriodicTask("flight_debug", 1.0 / config.debug_hz, self._build_flight_debug_payload, 0x1E25, now),
            PeriodicTask("time_sync", 1.0 / config.time_hz, self._build_time_sync_payload, 0x1E27, now,
                         sender=0x18, receiver=0x78, flags=0),
        ]
        # --sim-esc: impersonate ESC with the exact periodic stream observed
        # on a real CAN-attached T40 ESC (bottom_data_pack + imu_inter_pack +
        # keepalive + activation reply + diagnostic), plus synthesize
        # hms_switch ACK on demand so app.elf accepts the ESC as healthy.
        #
        # Packed sender/receiver pairs:
        #   0x1E/0x0F bottom_data_pack:  sender=DEV:esc(0x18) → RADAR:esc(0x78)
        #   0x1E/0x0B imu_inter_pack:    sender=DEV:esc(0x18) → RADAR:esc(0x78)
        #   0x1E/0xEA keepalive:         sender=DEV:esc(0x18) → RADAR:app(0x02)
        #   0x00/0x32 activation reply:  sender=DEV:esc(0x18) → RADAR:app(0x02)
        #                                 [+ duplicate to DEV:pc_assist(0x0A)]
        #   0x0E/0x01 diagnostic:        sender=DEV:esc(0x18) → 0xC3
        if config.sim_esc and not config.can_bridge:
            # 4.3 Hz ≈ 233 ms — the actual observed rate in cap1
            esc_fast = 1.0 / 4.3
            esc_slow = 2.0
            self.tasks.extend([
                PeriodicTask("sim_bottom_data_pack", esc_fast,
                             self._build_sim_bottom_payload, 0x1E0F, now,
                             sender=0x18, receiver=0x78, flags=0x00),
                PeriodicTask("sim_imu_inter_pack", esc_fast,
                             self._build_sim_imu_payload, 0x1E0B, now,
                             sender=0x18, receiver=0x78, flags=0x00),
                PeriodicTask("sim_keepalive_ea", esc_slow,
                             lambda: bytes.fromhex(SIM_ESC_KEEPALIVE_EA_HEX),
                             0x1EEA, now,
                             sender=0x18, receiver=0x02, flags=0x00),
                PeriodicTask("sim_activation_app", esc_slow,
                             lambda: bytes.fromhex(SIM_ESC_ACTIVATION_HEX),
                             0x0032, now,
                             sender=0x18, receiver=0x02, flags=0x20),
                PeriodicTask("sim_activation_assist", esc_slow,
                             lambda: bytes.fromhex(SIM_ESC_ACTIVATION_HEX),
                             0x0032, now + 0.001,  # tiny stagger
                             sender=0x18, receiver=0x0A, flags=0x20),
                PeriodicTask("sim_diag_0e01", esc_slow,
                             lambda: bytes.fromhex(SIM_ESC_DIAG_0E01_HEX),
                             0x0E01, now,
                             sender=0x18, receiver=0xC3, flags=0x20),
            ])

        # --replay-esc: load captured ESC→app stream and schedule its
        # replay. Same seq_bump trick as the standalone helper used to
        # have: each loop iteration shifts every seq by +1000 so the
        # app doesn't dedup us against the previous pass.
        self._replay_events: list[ReplayEvent] = []
        self._replay_idx = 0
        self._replay_origin: Optional[float] = None
        self._replay_seq_bump = 0
        self._replay_loops_completed = 0
        if config.replay_esc and not config.can_bridge:
            self._replay_events = load_replay_events(
                config.replay_esc, only_motor=config.replay_esc_only_motor,
            )
            if not self._replay_events:
                print(f"[warn] --replay-esc: no CAN_TO_UDP frames in "
                      f"{config.replay_esc}, replay disabled")
            else:
                from collections import Counter
                bd = Counter((e.cmd_set, e.cmd_id) for e in self._replay_events)
                duration = self._replay_events[-1].rel_ts
                print(f"[cfg] replay_esc={config.replay_esc} "
                      f"events={len(self._replay_events)} "
                      f"duration={duration:.1f}s "
                      f"loop={config.replay_esc_loop} speed={config.replay_esc_speed}x "
                      f"only_motor={config.replay_esc_only_motor}")
                for (cs, ci), cnt in sorted(bd.items(), key=lambda x: -x[1]):
                    name = MOTOR_CMD_IDS.get(ci, "") if cs == 0x1E else ""
                    print(f"       cs=0x{cs:02X} ci=0x{ci:02X}"
                          f"{('(' + name + ')') if name else '':<22} x{cnt}")

        self._last_record_id = 0
        self._record_ids: dict[int, tuple[float, int]] = {}
        self._recorder_log_fh = None
        if config.sim_recorder and self.capture_root is not None:
            path = self.capture_root / "recorder" / "rpc_03d7.jsonl"
            try:
                path.parent.mkdir(exist_ok=True)
                self._recorder_log_fh = path.open("a", encoding="utf-8", buffering=1)
            except OSError as exc:
                print(f"[warn] recorder capture disabled: {exc}")

    def _init_plotter(self, config: ClientConfig) -> Optional[LivePlotter]:
        if not config.plot:
            return None
        try:
            return LivePlotter(config)
        except RuntimeError as exc:
            print(f"[warn] live plot disabled: {exc}")
            return None

    def _init_capture_root(self, capture_dir: Optional[str]) -> Optional[Path]:
        if not capture_dir:
            return None
        session_name = f"radar_capture_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
        root = Path(capture_dir) / session_name
        for dirname in ("v1_raw", "v2_raw", "perception", "blackbox", "data_transfer", "rti", "can"):
            (root / dirname).mkdir(parents=True, exist_ok=True)
        return root

    def _write_capture_bytes(self, relative_path: str, data: bytes) -> None:
        if self.capture_root is None:
            return
        path = self.capture_root / relative_path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)

    def _write_capture_text(self, relative_path: str, data: str) -> None:
        if self.capture_root is None:
            return
        path = self.capture_root / relative_path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(data, encoding="utf-8")

    def _write_capture_json(self, relative_path: str, payload: dict[str, Any]) -> None:
        if self.capture_root is None:
            return
        path = self.capture_root / relative_path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")

    def _capture_v1_frame(self, frame: V1Frame, raw_frame: bytes) -> None:
        label = safe_label(MSG_NAMES.get(frame.msg_id, f"unknown_0x{frame.msg_id:04x}"))
        self._write_capture_bytes(
            f"v1_raw/{frame.seq:05d}_{frame.msg_id:04x}_{label}.bin",
            raw_frame,
        )

    def _capture_v2_frame_raw(self, frame: V2Frame, raw_frame: bytes) -> None:
        label = safe_label(MSG_NAMES.get(frame.msg_id, f"unknown_0x{frame.msg_id:04x}"))
        self._write_capture_bytes(
            f"v2_raw/{frame.seq:010d}_{frame.msg_id:04x}_{label}.bin",
            raw_frame,
        )

    def _handle_perception_frame(self, frame: V2Frame) -> None:
        payload = frame.payload
        subtype = int.from_bytes(payload[65:69], "little") if len(payload) >= PERCEPTION_1E61_HEADER_LEN else -1
        subtype_name = perception_subtype_name(subtype)
        stem = f"1e61_seq{frame.seq:010d}_sub{subtype}_{safe_label(subtype_name)}"
        self._write_capture_bytes(f"perception/{stem}.bin", payload)
        try:
            subtype, entries = decode_perception_1e61_entries(payload)
        except ValueError as exc:
            print(f"[rx/v2] {exc}")
            self._write_capture_json(
                f"perception/{stem}.json",
                {
                    "seq": frame.seq,
                    "sender": f"0x{frame.sender:04X}",
                    "receiver": f"0x{frame.receiver:04X}",
                    "payload_len": len(payload),
                    "error": str(exc),
                },
            )
            return
        time_us = struct.unpack_from("<I", payload, 55)[0]
        if payload[63] & 0x08 and not self._reported_angle_sync_failure:
            self._reported_angle_sync_failure = True
            print("[sync] Startup angle check failed or timed out (1E61 +63 bit 3). "
                  "Restarting the client does not repeat the check.")
        self._plot(LivePlotter.update_perception, frame.seq, subtype, entries, time_us, payload[63])
        print(format_perception_1e61(subtype, entries, len(payload), self.config.dump_entries))
        if self.capture_root is None:
            return
        self._write_capture_json(
            f"perception/{stem}.json",
            {
                "seq": frame.seq,
                "sender": f"0x{frame.sender:04X}",
                "receiver": f"0x{frame.receiver:04X}",
                "payload_len": len(payload),
                "subtype": subtype,
                "subtype_name": perception_subtype_name(subtype),
                "dds_hint": PERCEPTION_DDS_HINTS.get(subtype),
                "entry_count": len(entries),
                "header_hex": payload[:PERCEPTION_1E61_HEADER_LEN].hex(),
                "entry_preview": entries[: min(32, len(entries))],
            },
        )
        self._write_capture_text(
            f"perception/{stem}.csv",
            build_perception_csv(subtype, entries),
        )

    def _current_simulated_motion(self) -> tuple[float, float, float, float, float, float]:
        cfg = self.config
        if not cfg.sim_axis or cfg.sim_amplitude_m <= 0.0 or cfg.sim_period_sec <= 0.0:
            return (cfg.pos_x_m, cfg.pos_y_m, cfg.pos_z_m, cfg.vel_x_mps, cfg.vel_y_mps, cfg.vel_z_mps)
        phase = (time.monotonic() - self.start_monotonic) * (2.0 * math.pi / cfg.sim_period_sec)
        offset = cfg.sim_amplitude_m * math.sin(phase)
        velocity = cfg.sim_amplitude_m * (2.0 * math.pi / cfg.sim_period_sec) * math.cos(phase)
        pos_x = cfg.pos_x_m
        pos_y = cfg.pos_y_m
        pos_z = cfg.pos_z_m
        vel_x = cfg.vel_x_mps
        vel_y = cfg.vel_y_mps
        vel_z = cfg.vel_z_mps
        if cfg.sim_axis == "x":
            pos_x += offset
            vel_x += velocity
        elif cfg.sim_axis == "y":
            pos_y += offset
            vel_y += velocity
        elif cfg.sim_axis == "z":
            pos_z += offset
            vel_z += velocity
        return (pos_x, pos_y, pos_z, vel_x, vel_y, vel_z)

    def _build_flight_debug_payload(self) -> bytes:
        cfg = self.config
        if cfg.flight_debug_hex:
            return parse_fixed_hex_payload(cfg.flight_debug_hex, 38)
        return build_flight_debug_payload()

    def _current_flight_mode(self) -> int:
        """Return the flight_mode byte to put in the next flight_pos payload.

        Reverse-engineered quirk (sub_65F10 pm state machine): the radar
        only ever transitions into pm3 (200 MHz real-flight mode) when it
        sees flight_mode change from 1 → 2. Holding flight_mode == 2
        statically leaves pm stuck at 1. On real aircraft the FC naturally
        sweeps through flight_mode=1 during init; on bench we need to
        emulate that ramp. Default: spend the first fm_ramp_sec seconds
        sending flight_mode=1, then switch to cfg.flight_mode (=2).
        """
        cfg = self.config
        if cfg.fm_ramp_sec > 0.0:
            elapsed = time.monotonic() - self.start_monotonic
            if elapsed < cfg.fm_ramp_sec:
                return 1
        return cfg.flight_mode & 0xFF

    def _build_flight_pos_payload(self, *, for_sync: bool = False) -> bytes:
        payload = bytearray(66)
        cfg = self.config
        pos_x_m, pos_y_m, pos_z_m, vel_x_mps, vel_y_mps, vel_z_mps = self._current_simulated_motion()
        struct.pack_into("<4f", payload, 0, 1.0, 0.0, 0.0, 0.0)
        struct.pack_into("<h", payload, 16, encode_scaled_i16(pos_x_m, 0.001))
        struct.pack_into("<h", payload, 18, encode_scaled_i16(pos_y_m, 0.001))
        struct.pack_into("<h", payload, 20, encode_scaled_i16(pos_z_m, 0.001))
        struct.pack_into("<h", payload, 22, encode_scaled_i16(vel_x_mps, 0.001))
        struct.pack_into("<h", payload, 24, encode_scaled_i16(vel_y_mps, 0.001))
        struct.pack_into("<h", payload, 26, encode_scaled_i16(vel_z_mps, 0.001))
        struct.pack_into("<h", payload, 28, encode_scaled_i16(cfg.aux_x, 0.01))
        struct.pack_into("<h", payload, 30, encode_scaled_i16(cfg.aux_y, 0.01))
        struct.pack_into("<h", payload, 32, encode_scaled_i16(cfg.aux_z, 0.01))
        struct.pack_into("<f", payload, 34, 0.0)
        payload[38] = self._current_flight_mode()
        payload[39] = cfg.flight_flags & 0xFF
        struct.pack_into("<d", payload, 40, cfg.lat_deg)
        struct.pack_into("<d", payload, 48, cfg.lon_deg)
        payload[56] = cfg.gps_valid & 0xFF
        struct.pack_into("<Q", payload, 57, time.monotonic_ns() // 1000)
        payload[65] = (cfg.pose_tag & 0xFF) or int(for_sync)
        return bytes(payload)

    def _build_time_sync_payload(self) -> bytes:
        self.time_sync_counter += 1
        return build_time_sync_payload(self.time_sync_counter, self._build_flight_pos_payload(for_sync=True))

    def _next_seq(self) -> int:
        value = self.v1_seq & 0xFFFF
        self.v1_seq = (self.v1_seq + 1) & 0xFFFF
        return value

    def send_v1(self, msg_id: int, payload: bytes, label: str,
                sender: Optional[int] = None,
                receiver: Optional[int] = None,
                flags: Optional[int] = None,
                seq: Optional[int] = None) -> None:
        seq_val = seq if seq is not None else self._next_seq()
        sender_b = sender if sender is not None else self.config.sender
        receiver_b = receiver if receiver is not None else self.config.receiver
        flags_b = flags if flags is not None else self.config.flags
        frame = build_v1_frame(
            msg_id=msg_id,
            payload=payload,
            seq=seq_val,
            sender=sender_b,
            receiver=receiver_b,
            flags=flags_b,
        )
        self.control_sock.sendto(frame, (self.config.radar_ip, self.config.control_remote_port))
        print(
            f"[tx/v1] {label} msg=0x{msg_id:04X} len={len(payload)} "
            f"seq={seq_val} sender=0x{sender_b:02X} receiver=0x{receiver_b:02X} "
            f"flags=0x{flags_b:02X} "
            f"to={self.config.radar_ip}:{self.config.control_remote_port}"
        )

    def send_one_shots(self) -> None:
        if self.config.send_motor_start:
            self.send_v1(
                0x1E22,
                build_flight_ctrl_payload(self.config.motor_start_subid, True),
                f"motor_start_subid_{self.config.motor_start_subid}",
            )
        if self.config.send_sample_start:
            self.send_v1(0x1E26, build_sample_ctrl_payload(1), "sample_start")
        if self.config.send_sample_mark:
            self.send_v1(0x1E26, build_sample_ctrl_payload(10), "sample_mark")
        if self.config.send_data_start_type is not None:
            self.send_v1(
                0x1EFC,
                build_req_or_terminate_data_payload(0, self.config.send_data_start_type),
                f"data_start_type_{self.config.send_data_start_type}",
            )
        if self.config.send_data_end_type is not None:
            self.send_v1(
                0x1EFC,
                build_req_or_terminate_data_payload(1, self.config.send_data_end_type),
                f"data_end_type_{self.config.send_data_end_type}",
            )

    def _plot(self, update: Callable, *args: Any) -> None:
        if self.plotter is not None:
            self._plot_updates.append((update, time.monotonic(), args))

    def run(self) -> None:
        if self.plotter is None:
            self._io_loop()
            return

        # Matplotlib runs on the main thread. A slow redraw must not stall CAN or UDP.
        with ThreadPoolExecutor(max_workers=1) as pool:
            link = pool.submit(self._io_loop)
            try:
                while self.running and not link.done() and self.plotter.is_alive():
                    while self._plot_updates:
                        update, received, args = self._plot_updates.popleft()
                        update(self.plotter, received, *args)
                    self.plotter.poll()
            finally:
                self.running = False
            link.result()

    def _io_loop(self) -> None:
        if not self.running:
            return
        self.send_one_shots()
        while self.running:
            now = time.monotonic()
            timeout = 0.25
            for task in self.tasks:
                if now >= task.next_at:
                    self.send_v1(
                        task.msg_id, task.builder(), task.name,
                        sender=task.sender,
                        receiver=task.receiver,
                        flags=task.flags,
                    )
                    task.next_at = now + task.interval
                timeout = min(timeout, max(0.0, task.next_at - now))
            # Replay ESC stream (if loaded)
            if self._replay_events:
                timeout = min(timeout, self._tick_replay(now))
            read_socks = [self.control_sock, self.v2_sock]
            if self.can_device is not None:
                read_socks.append(self.can_device.sock)
            readable, _, _ = select.select(read_socks, [], [], timeout)
            for sock_obj in readable:
                if not self.running:
                    return
                if self.can_device is not None and sock_obj is self.can_device.sock:
                    self._handle_can_readable()
                    continue
                data, peer = sock_obj.recvfrom(65535)
                if sock_obj is self.control_sock:
                    self.handle_v1_datagram(data, peer)
                else:
                    self.handle_v2_datagram(data, peer)

    def handle_v1_datagram(self, data: bytes, peer: tuple[str, int]) -> None:
        frame = parse_v1_frame(data)
        if frame is None:
            print(f"[rx/v1] invalid frame from {peer[0]}:{peer[1]} len={len(data)}")
            print(hexdump(data[:64]))
            return
        if (frame.msg_id == 0x03D7 and self.config.sim_recorder
                and self._handle_recorder_rpc(frame, data, peer)):
            return
        self._capture_v1_frame(frame, data)
        name = MSG_NAMES.get(frame.msg_id, "unknown")
        cmd_set = (frame.msg_id >> 8) & 0xFF
        cmd_id = frame.msg_id & 0xFF
        print(
            f"[rx/v1] msg=0x{frame.msg_id:04X}({name}) len={len(frame.payload)} seq={frame.seq} "
            f"sender=0x{frame.sender:02X} receiver=0x{frame.receiver:02X} flags=0x{frame.flags:02X} "
            f"from={peer[0]}:{peer[1]}"
        )
        # Motor / ESC-oriented DUML traveling through the FC bridge path.
        # Handle BEFORE the generic print paths so we log the forward/ACK
        # action alongside the rx log.
        if cmd_set == 0x1E and cmd_id in MOTOR_CMD_IDS:
            if frame.msg_id == 0x1E0D and (
                peer != (self.config.radar_ip, self.config.control_remote_port)
                or frame.sender != 0x78 or frame.receiver != 0x18
                or frame.flags != 0 or len(frame.payload) != 7
            ):
                return
            if self._handle_motor_cmd(frame, data, cmd_id):
                return
        if frame.msg_id == 0x1EFD:
            self._handle_data_transfer(frame)
        elif frame.msg_id in (0x1E62, 0x1E32):
            try:
                result = decode_avoidance_result(frame.payload)
            except ValueError as exc:
                print(f"[rx/v1] {exc}")
                return
            self._plot(LivePlotter.update_v1_status, frame.msg_id, result)
            print(format_avoidance_result(result))
        elif frame.payload:
            print(hexdump(frame.payload[: min(48, len(frame.payload))]))

    def _record_id_for_seq(self, seq: int) -> int:
        now = time.monotonic()
        self._record_ids = {
            key: entry for key, entry in self._record_ids.items() if now - entry[0] < 10
        }
        if seq not in self._record_ids:
            self._last_record_id = self._last_record_id % 999 + 1
            self._record_ids[seq] = (now, self._last_record_id)
        return self._record_ids[seq][1]

    def _handle_recorder_rpc(self, frame: V1Frame, raw: bytes, peer: tuple[str, int]) -> bool:
        p = frame.payload
        if (peer != (self.config.radar_ip, self.config.control_remote_port)
                or frame.sender != 0x78 or frame.receiver != 0x1D
                or len(p) < 3 or p[0] != 1):
            return False
        api, attr = p[1], p[2]
        rx_time = time.time()
        ack = None
        if api == 2:
            if frame.flags != 0 or attr & 1 or not 4 <= len(p) <= 987:
                return False
        elif frame.flags != 0x40:
            return False
        elif p == b"\x01\x09\x00":
            ack = struct.pack("<H", self._record_id_for_seq(frame.seq))
        elif api == 1:
            if attr & 1:
                if len(p) != 269 or p[3:5] != b"RD" or not p[5:9].isdigit() or p[9:13] != b".DAT":
                    return False
            elif len(p) != 259:
                return False
            ack = b""
        elif api == 4 and attr & 1 and 10 <= len(p) <= 266:
            # The block's local ID may differ from the ID used in the filename.
            ack = p[5:9]
        elif api == 10 and len(p) == 5:
            ack = p[3:5]
        else:
            return False

        # Send before capture so a slow or failing disk cannot withhold the ACK.
        tx = None
        if ack is not None:
            reply = build_v1_frame(frame.msg_id, p[:3] + b"\0" + ack, frame.seq,
                                   frame.receiver, frame.sender, frame.flags | 0x80)
            try:
                self.control_sock.sendto(reply, peer)
                tx = reply
            except OSError as exc:
                print(f"[warn] recorder 1,{api} ACK failed: {exc}")
        if self._recorder_log_fh is not None:
            self._log_recorder_rpc(frame.seq, rx_time, raw, tx)
        if tx and api == 4 and p[9] == 0:
            print(f"[recorder] ACK sent for last config block {int.from_bytes(p[5:9], 'little')}")
        return True

    def _log_recorder_rpc(self, seq: int, rx_time: float, rx: bytes, tx: Optional[bytes]) -> None:
        fh = self._recorder_log_fh
        try:
            for ts, direction, data in ((rx_time, "rx", rx), (time.time(), "tx", tx)):
                if data is not None:
                    row = {"ts": ts, "dir": direction, "seq": seq, "frame_hex": data.hex()}
                    fh.write(json.dumps(row) + "\n")
        except (OSError, ValueError) as exc:
            print(f"[warn] recorder capture disabled: {exc}")
            self._recorder_log_fh = None
            try:
                fh.close()
            except OSError:
                pass

    # ── CAN logging helpers ─────────────────────────────────────────────
    def _log_can_raw(self, can_id: int, data: bytes) -> None:
        """Write one candump-compatible line. Direction is encoded by
        can_id (tx uses can_tx_id, rx uses can_rx_id) — `canplayer` can
        replay the file verbatim without modification."""
        if self._can_raw_log_fh is None:
            return
        try:
            self._can_raw_log_fh.write(
                f"({time.time():.6f}) {self.config.can_bridge} "
                f"{can_id:03X}#{data.hex().upper()}\n"
            )
        except OSError:
            pass

    def _log_can_duml(self, direction: str, can_id: int, frame_bytes: bytes) -> None:
        """Write one JSON-lines record describing a reassembled DUML frame.
        direction ∈ {"UDP_TO_CAN","CAN_TO_UDP"}."""
        if self._can_duml_log_fh is None:
            return
        parsed = parse_v1_frame(frame_bytes)
        record: dict[str, Any] = {
            "ts": time.time(),
            "dir": direction,
            "can_id": f"0x{can_id:03X}",
            "frame_len": len(frame_bytes),
            "frame_hex": frame_bytes.hex(),
        }
        if parsed is not None:
            cs = (parsed.msg_id >> 8) & 0xFF
            ci = parsed.msg_id & 0xFF
            cmd_name = MOTOR_CMD_IDS.get(ci, "") if cs == 0x1E else ""
            record.update({
                "sender": f"0x{parsed.sender:02X}",
                "receiver": f"0x{parsed.receiver:02X}",
                "seq": parsed.seq,
                "flags": f"0x{parsed.flags:02X}",
                "cmd_set": f"0x{cs:02X}",
                "cmd_id": f"0x{ci:02X}",
                "cmd_name": cmd_name,
                "payload_hex": parsed.payload.hex(),
            })
        else:
            record["parse_error"] = True
        try:
            self._can_duml_log_fh.write(json.dumps(record, ensure_ascii=False) + "\n")
        except OSError:
            pass

    def _send_to_esc(self, frame: bytes) -> None:
        can_id = self.config.can_tx_id
        for offset in range(0, len(frame), 8):
            chunk = frame[offset:offset + 8]
            self.can_device.send_can(can_id, chunk)
            self._log_can_raw(can_id, chunk)
        self._log_can_duml("UDP_TO_CAN", can_id, frame)

    def close(self) -> bool:
        """Return whether the stop commands were sent. RPM needs separate feedback."""
        self.running = False
        cfg = self.config
        messages = []
        sent = True
        try:
            if self.control_sock is not None:
                payload = build_flight_ctrl_payload(cfg.motor_start_subid, False)
                frame = build_v1_frame(0x1E22, payload, self._next_seq(), cfg.sender, cfg.receiver, cfg.flags)
                try:
                    self.control_sock.sendto(frame, (cfg.radar_ip, cfg.control_remote_port))
                    messages.append(f"[shutdown] sent 0x1E22 flight_ctrl motor_stop "
                                    f"(sub_id={cfg.motor_start_subid}) → {cfg.radar_ip}:{cfg.control_remote_port}")
                except OSError as exc:
                    sent = False
                    messages.append(f"[shutdown] motor_stop UDP tx failed: {exc}")
                time.sleep(0.15)  # Allow the radar to process flight_ctrl before stopping the ESC.

            if self.can_device is not None:
                frame = build_v1_frame(0x1E80, b"\0\0", self._next_seq(), 0x78, 0x18, 0)
                try:
                    self._send_to_esc(frame)
                    time.sleep(0.05)
                    messages.append(f"[bridge] shutdown: sent motor_speed=0 to ESC "
                                    f"({len(frame)}B → can_id=0x{cfg.can_tx_id:03X})")
                except OSError as exc:
                    sent = False
                    messages.append(f"[bridge] shutdown motor-stop tx failed: {exc}")
        finally:
            for name in ("can_device", "_can_raw_log_fh", "_can_duml_log_fh", "_recorder_log_fh",
                         "control_sock", "v2_sock"):
                handle = getattr(self, name)
                if handle is not None:
                    with suppress(OSError):
                        handle.close()
                    setattr(self, name, None)

        # A broken stdout must never interrupt the stop sequence.
        if messages:
            with suppress(OSError):
                print(*messages, sep="\n")
        return sent

    def _handle_motor_cmd(self, frame: V1Frame, raw: bytes, cmd_id: int) -> bool:
        """Route motor/ESC DUML (cmd_set=0x1E). Returns True if we handled it
        and the caller should skip the generic hexdump path."""
        label = MOTOR_CMD_IDS.get(cmd_id, f"0x{cmd_id:02X}")
        if cmd_id == 0x0D:
            label += f" reported_ok={frame.payload[2]}"
        is_response = (frame.flags & 0x80) != 0
        direction = "app→esc" if not is_response else "esc→app(ack)"
        if self.can_device is not None:
            # The ESC routes PC Assistant traffic (e.g. 0x1EF9) straight back onto CAN.
            if not self.running or frame.receiver == 0x0A:
                return False
            try:
                self._send_to_esc(raw)
            except OSError as exc:
                print(f"[bridge] CAN tx failed: {exc}")
                return False
            print(
                f"[bridge] UDP→CAN {direction} motor_{label} "
                f"cmd_id=0x{cmd_id:02X} {len(raw)}B → can_id=0x{self.config.can_tx_id:03X}"
            )
            return True
        # Software simulator path — triggers when either --sim-esc or
        # --replay-esc is active (both impersonate ESC on UDP and need the
        # same inbound-handling semantics for app→ESC cmds).
        if self.config.sim_esc or self.config.replay_esc:
            if cmd_id == 0x83 and not is_response:
                # hms_switch request — reply with ACK [ack_ret=0, value=1]
                # so hms_switch_ack_handler writes unk_282DEC = 2.
                ack_payload = build_hms_switch_ack_payload(0, 1)
                # Swap sender/receiver and set is_response bit, preserving
                # the cmd_type/enc_type nibbles.
                ack_flags = (frame.flags & 0x7F) | 0x80
                self.send_v1(
                    msg_id=frame.msg_id,
                    payload=ack_payload,
                    label=f"sim_ack_{label}",
                    sender=frame.receiver,
                    receiver=frame.sender,
                    flags=ack_flags,
                    seq=frame.seq,       # ACK MUST echo the request's seq
                )
                return True
            if cmd_id == 0xF9 and not is_response:
                # Real ESC was observed (cap1) to echo F9 back with the
                # same sender/receiver/seq/payload after ~270 ms. This is
                # NOT socketcan loopback (wrong timing) — the ESC genuinely
                # re-emits the frame as a liveness response. Without this
                # echo, app.elf may consider the ESC silent on its periodic
                # state-check channel and hold perception output.
                try:
                    self.send_v1(
                        msg_id=frame.msg_id,
                        payload=frame.payload,
                        label="sim_echo_motor_state_f9",
                        sender=frame.sender,       # same, no swap
                        receiver=frame.receiver,   # same
                        flags=frame.flags,
                        seq=frame.seq,             # echo the request's seq
                    )
                except Exception as exc:
                    print(f"[sim] F9 echo failed: {exc}")
                return True
            if cmd_id in (0x80, 0x81, 0x82, 0x09, 0x0A, 0x0D):
                # Fire-and-forget — app.elf does not register a callback
                # (sub_3321C / sub_30208 paths). Just log and swallow.
                print(
                    f"[sim] {direction} motor_{label} cmd_id=0x{cmd_id:02X} "
                    f"payload={frame.payload.hex()} (no ack)"
                )
                return True
        # No bridge, no sim → log the payload preview so the user can see
        # what app.elf tried to send, then defer to the generic hexdump.
        print(
            f"[motor] {direction} {label} cmd_id=0x{cmd_id:02X} "
            f"payload={frame.payload.hex()}"
        )
        return False

    def _handle_can_readable(self) -> None:
        """Pump ready CAN frames through DumlStreamParser and relay
        complete DUML frames back to app.elf over UDP."""
        while self.running:
            try:
                can_id, dlc, data, _, _, is_err = self.can_device.recv()
            except BlockingIOError:
                break
            except OSError as exc:
                print(f"[bridge] CAN rx error: {exc}")
                break
            if is_err or not data:
                continue
            # Log every raw CAN rx chunk — this is what a pure-sim server
            # will need to emit on its virtual CAN bus when replaying.
            chunk = data[:dlc]
            self._log_can_raw(can_id, chunk)
            for duml_frame in self.can_parser.feed(chunk):
                try:
                    self.control_sock.sendto(
                        duml_frame,
                        (self.config.radar_ip, self.config.control_remote_port),
                    )
                except OSError as exc:
                    print(f"[bridge] UDP tx failed: {exc}")
                    continue
                self._log_can_duml("CAN_TO_UDP", can_id, duml_frame)
                parsed = parse_v1_frame(duml_frame)
                if parsed is None:
                    print(f"[bridge] CAN→UDP {len(duml_frame)}B (unparseable)")
                    continue
                cs = (parsed.msg_id >> 8) & 0xFF
                ci = parsed.msg_id & 0xFF
                label = MOTOR_CMD_IDS.get(ci, f"0x{ci:02X}") if cs == 0x1E else f"0x{parsed.msg_id:04X}"
                print(
                    f"[bridge] CAN→UDP msg=0x{parsed.msg_id:04X}({label}) "
                    f"len={len(parsed.payload)} seq={parsed.seq} "
                    f"sender=0x{parsed.sender:02X} receiver=0x{parsed.receiver:02X} "
                    f"flags=0x{parsed.flags:02X}"
                )

    def _tick_replay(self, now: float) -> float:
        """Emit any replay frames whose scheduled time has arrived; return
        the time (seconds) until the next replay frame is due so the outer
        select() can sleep efficiently."""
        if self._replay_origin is None:
            self._replay_origin = now
        speed = max(self.config.replay_esc_speed, 0.01)
        while self._replay_idx < len(self._replay_events):
            ev = self._replay_events[self._replay_idx]
            due = self._replay_origin + ev.rel_ts / speed
            if due > now:
                return due - now
            self._send_replay_frame(ev)
            self._replay_idx += 1
        # Hit end-of-recording — either loop or stop.
        if self.config.replay_esc_loop:
            self._replay_loops_completed += 1
            self._replay_seq_bump = (self._replay_seq_bump + 1000) & 0xFFFF
            self._replay_origin = now
            self._replay_idx = 0
            print(f"[replay] looped iteration #{self._replay_loops_completed+1} "
                  f"(seq_bump={self._replay_seq_bump})")
            return 0.0
        # No loop: disable replay so we don't keep falling through here.
        self._replay_events = []
        print("[replay] end of recording, replay disabled (--no-replay-loop)")
        return 0.25

    def _send_replay_frame(self, ev: ReplayEvent) -> None:
        """Send one ESC→app replay frame, rewriting its seq on each loop
        so app.elf doesn't dedup us against the previous pass."""
        if self._replay_seq_bump:
            frame = bytearray(ev.frame)
            orig_seq = struct.unpack_from("<H", frame, 6)[0]
            new_seq = (orig_seq + self._replay_seq_bump) & 0xFFFF
            struct.pack_into("<H", frame, 6, new_seq)
            # CRC16 covers everything except the last 2 bytes
            struct.pack_into("<H", frame, len(frame) - 2,
                             dji_crc16(bytes(frame[:-2])))
            payload = bytes(frame)
        else:
            payload = ev.frame
        try:
            self.control_sock.sendto(
                payload,
                (self.config.radar_ip, self.config.control_remote_port),
            )
        except OSError as exc:
            print(f"[replay] sendto failed: {exc}")

    def _build_sim_bottom_payload(self) -> bytes:
        """Emit the byte-precise bottom_data_pack (44B) observed from a
        real CAN-attached ESC. byte[28] is toggled by sim_esc_fix_ok so
        we can also model the 'ESC not reached target' state for tests."""
        pkt = bytearray(bytes.fromhex(SIM_ESC_BOTTOM_DATA_PACK_HEX))
        pkt[28] = 0x01 if self.config.sim_esc_fix_ok else 0x00
        return bytes(pkt)

    def _build_sim_imu_payload(self) -> bytes:
        """radar_imu_inter_pack (26B): byte[0]=0x01, rest zero — the three
        float32 fields at [14..25] decode to 0.0 which matches a static
        bench aircraft pose."""
        return bytes.fromhex(SIM_ESC_IMU_INTER_PACK_HEX)

    def _handle_data_transfer(self, frame: V1Frame) -> None:
        """Reassemble 0x1EFD data transfer packets and summarize the recovered frame."""
        pkt = parse_data_transfer_packet(frame.payload)
        if pkt is None:
            return

        dt = self.data_transfer

        if pkt["type"] == "data":
            # New frame?
            if pkt["frame_index"] != dt.current_frame_index:
                if dt.current_frame_index >= 0 and dt.received_pkgs > 0:
                    print(f"[1EFD] frame {dt.current_frame_index} incomplete ({dt.received_pkgs} pkgs), discarded")
                dt.reset(pkt["frame_index"])
                dt.expected_pkg_num = pkt["pkg_num"]
                dt.chirp_count = pkt["chirp_count"]
                dt.col_count = pkt["col_count"]
                dt.row_count = pkt["row_count"]
                dt.frame_kind = "unknown"

            valid_len = min(pkt["data_valid_num"], len(pkt["data"]))
            dt.data_buf.extend(pkt["data"][:valid_len])
            dt.received_pkgs += 1

        elif pkt["type"] == "final":
            if pkt["frame_index"] != dt.current_frame_index:
                # Orphan final packet
                print(f"[1EFD] orphan final for frame {pkt['frame_index']}")
                dt.reset()
                return

            total_bytes = len(dt.data_buf)
            if total_bytes < 1:
                print(f"[1EFD] frame {dt.current_frame_index}: too little data ({total_bytes} bytes)")
                dt.reset()
                return

            dt.frame_kind = classify_data_transfer_frame(
                dt.chirp_count,
                dt.col_count,
                dt.row_count,
                total_bytes,
            )
            summary, meta = summarize_data_transfer_frame(
                dt.frame_kind,
                bytes(dt.data_buf),
                dt.chirp_count,
                dt.col_count,
                dt.row_count,
            )

            print(
                f"[1EFD] frame {dt.current_frame_index} complete: pkgs={dt.received_pkgs}/{dt.expected_pkg_num} "
                f"bytes={total_bytes} kind={dt.frame_kind} crc32=0x{pkt['frame_crc32']:08X}"
            )
            print(summary)

            stem = f"data_transfer/frame_{dt.current_frame_index:06d}_{safe_label(dt.frame_kind)}"
            self._write_capture_bytes(f"{stem}.bin", bytes(dt.data_buf))
            self._write_capture_json(
                f"{stem}.json",
                {
                    "frame_index": dt.current_frame_index,
                    "frame_kind": dt.frame_kind,
                    "chirp_count": dt.chirp_count,
                    "col_count": dt.col_count,
                    "row_count": dt.row_count,
                    "received_pkgs": dt.received_pkgs,
                    "expected_pkg_num": dt.expected_pkg_num,
                    "total_bytes": total_bytes,
                    "frame_crc32": f"0x{pkt['frame_crc32']:08X}",
                    "summary": meta,
                },
            )
            self._write_capture_text(f"{stem}.txt", summary + "\n")

            if dt.frame_kind == "profile256_i16_shifted_u32":
                usable = min(len(dt.data_buf) // 4, 256)
                values = np.frombuffer(bytes(dt.data_buf[: usable * 4]), dtype="<u4").astype(np.float64)
                if usable < 256:
                    values = np.pad(values, (0, 256 - usable))
                elif usable > 256:
                    values = values[:256]
                self._plot(LivePlotter.update_rti, values)
                self._write_capture_bytes(
                    f"rti/frame_{dt.current_frame_index:06d}.bin",
                    bytes(dt.data_buf),
                )

            dt.reset()

    def handle_v2_datagram(self, data: bytes, peer: tuple[str, int]) -> None:
        frame = parse_v2_frame(data)
        if frame is None:
            print(f"[rx/v2] invalid frame from {peer[0]}:{peer[1]} len={len(data)}")
            print(hexdump(data[:64]))
            return
        self._capture_v2_frame_raw(frame, data)
        name = MSG_NAMES.get(frame.msg_id, "unknown")
        print(
            f"[rx/v2] msg=0x{frame.msg_id:04X}({name}) len={len(frame.payload)} seq={frame.seq} "
            f"sender=0x{frame.sender:04X} receiver=0x{frame.receiver:04X} from={peer[0]}:{peer[1]}"
        )
        if frame.msg_id == 0x1E61:
            self._handle_perception_frame(frame)
        elif frame.msg_id == 0x00F0:
            try:
                meta, points = decode_blackbox_00f0(frame.payload)
            except ValueError as exc:
                print(f"[rx/v2] {exc}")
                return
            print(f"[00F0] frame={meta['frame_id']} fragment={meta['fragment']}/{meta['fragments']} "
                  f"points={len(points)}")
            self._write_capture_json(f"blackbox/00f0_seq{frame.seq:010d}.json", meta)
            if not self.config.rti_mode:
                self._plot(LivePlotter.update_raw, meta, points)
        elif frame.payload:
            print(hexdump(frame.payload[: min(64, len(frame.payload))]))


def parse_args() -> ClientConfig:
    parser = argparse.ArgumentParser(
        description=(
            "Minimal radar client skeleton. Sends DJI V1 control traffic to 192.168.8.2:50007 and "
            "listens for DJI V2 perception traffic on local 40204."
        )
    )
    parser.add_argument("--local-ip", default="192.168.8.1")
    parser.add_argument("--radar-ip", default="192.168.8.2")
    parser.add_argument("--control-local-port", type=int, default=50007)
    parser.add_argument("--control-remote-port", type=int, default=50007)
    parser.add_argument("--v2-local-port", type=int, default=40204)
    parser.add_argument("--sender", type=lambda v: int(v, 0), default=0x03)
    parser.add_argument("--receiver", type=lambda v: int(v, 0), default=0x00)
    parser.add_argument("--flags", type=lambda v: int(v, 0), default=0x00)
    parser.add_argument("--capture-dir")
    parser.add_argument("--sim-recorder", action="store_true",
                        help="Acknowledge radar recorder RPCs (0x03D7) on the bench. "
                             "Use --capture-dir to save requests and replies as JSONL.")
    parser.add_argument("--plot", action="store_true",
                        help="Show returns, candidates and tracks. Keys: n near zoom, w Wire overlay, "
                             "v expand side and ground, t terrain colours.")
    parser.add_argument("--plot-range-m", type=float, default=25.0)
    parser.add_argument("--plot-history-sec", type=float, default=3.0)
    parser.add_argument("--plot-refresh-hz", type=float, default=10.0)
    parser.add_argument("--plot-wire-window-sec", type=float, default=1.0,
                        help="Maximum age of live points, tracks and sectors (seconds, default 1.0).")
    parser.add_argument("--plot-ground-window-sec", type=float, default=2.0,
                        help="Ground_points density heatmap window (sec). "
                             "Default 2.0")
    parser.add_argument("--plot-terrain",
                        choices=("generic", "ground", "mountain", "fruiter"),
                        default="generic",
                        help="Candidate and track colours. "
                             "'generic' colours points by height. "
                             "'ground': z<-0.3m grey (ground), else red (obstacle). "
                             "'fruiter': z<-2 grey (below canopy), -2..+2 green "
                             "(canopy/work zone), >2 red (obstacle). 'mountain': "
                             "no z threshold (slope-based in FC, not mimicked here).")
    parser.add_argument("--pos-hz", type=float, default=20.0)
    parser.add_argument("--debug-hz", type=float, default=2.0)
    parser.add_argument("--time-hz", type=float, default=10.0)
    parser.add_argument("--dump-entries", type=int, default=3)
    parser.add_argument("--send-motor-start", action="store_true")
    parser.add_argument("--motor-start-subid", type=lambda v: int(v, 0), default=1)
    parser.add_argument("--send-sample-start", action="store_true")
    parser.add_argument("--send-sample-mark", action="store_true")
    parser.add_argument("--send-data-start-type", type=int, choices=(0, 1))
    parser.add_argument("--send-data-end-type", type=int, choices=(0, 1))
    parser.add_argument("--lat", type=float, default=0.0)
    parser.add_argument("--lon", type=float, default=0.0)
    parser.add_argument("--pos-x-m", type=float, default=0.0)
    parser.add_argument("--pos-y-m", type=float, default=0.0)
    parser.add_argument("--pos-z-m", type=float, default=0.0,
                        help="z-position in 0x1E21; NOTE: does NOT influence radar height gate (height is self-measured from ground points)")
    parser.add_argument("--vel-x-mps", type=float, default=0.0)
    parser.add_argument("--vel-y-mps", type=float, default=0.0)
    parser.add_argument("--vel-z-mps", type=float, default=0.0)
    parser.add_argument("--aux-x", type=float, default=0.0)
    parser.add_argument("--aux-y", type=float, default=0.0)
    parser.add_argument("--aux-z", type=float, default=0.0)
    parser.add_argument("--fm-ramp-sec", type=float, default=3.0,
                        help="Seconds to send flight_mode=1 before switching to "
                             "--flight-mode (default 2). Required because sub_65F10 "
                             "only enters pm3 on the 1→2 transition; static "
                             "flight_mode=2 leaves pm stuck at 1. 0 disables.")
    parser.add_argument("--flight-mode", type=lambda v: int(v, 0), default=2,
                        help="Flight mode in 0x1E21. In mode 2 the 1.6 m height gate applies "
                             "for the first 300 fusion cycles (about 3 s).")
    parser.add_argument("--flight-flags", type=lambda v: int(v, 0), default=0)
    parser.add_argument("--gps-valid", type=lambda v: int(v, 0), default=1)
    parser.add_argument("--pose-tag", type=lambda v: int(v, 0), default=0)
    parser.add_argument("--sim-axis", choices=("x", "y", "z"))
    parser.add_argument("--sim-amplitude-m", type=float, default=0.0)
    parser.add_argument("--sim-period-sec", type=float, default=6.0)
    parser.add_argument("--flight-debug-hex")
    parser.add_argument("--rti-history", type=int, default=200,
                        help="RTI waterfall depth in frames (default 200)")
    parser.add_argument("--rti", action="store_true",
                        help="Enable RTI waterfall mode (auto-enabled with --plot --send-data-start-type)")
    # FC-bridge / motor-sim
    bridge = parser.add_argument_group(
        "fc-bridge",
        "Bridge app.elf's motor DUML (cmd_set=0x1E) to a real ESC over CAN "
        "OR simulate ESC feedback in software (for bench without FC/ESC).",
    )
    bridge_mode = bridge.add_mutually_exclusive_group()
    bridge_mode.add_argument(
        "--can-bridge", metavar="IFACE",
        help="SocketCAN interface to bridge UDP↔CAN (e.g. can0). Forwards "
             "motor DUML from UDP to CAN verbatim and relays reassembled "
             "ESC CAN DUML back to app.elf via UDP.",
    )
    bridge_mode.add_argument(
        "--sim-esc", action="store_true",
        help="Simulate ESC entirely in software: emit the byte-precise "
             "periodic stream a real T40 ESC was observed to push "
             "(bottom_data_pack, imu_inter_pack, EA keepalive, activation "
             "reply, 0x0E/0x01 diag), plus synthesize hms_switch ACK on "
             "demand. Replaces the older --sim-bottom which was "
             "insufficient for app.elf to fully accept the ESC as healthy.",
    )
    bridge_mode.add_argument(
        "--sim-bottom", dest="sim_esc_alias", action="store_true",
        help="DEPRECATED alias for --sim-esc (same behaviour).",
    )
    bridge_mode.add_argument(
        "--replay-esc", metavar="DUML_JSONL",
        help="Replay a captured can/duml.jsonl (from a prior --can-bridge "
             "+ --capture-dir run) back at app.elf. Highest-fidelity "
             "option since it's a byte-exact replay of real ESC output. "
             "hms_switch ACKs are synthesized on-demand since the "
             "recording typically won't cover them.",
    )
    bridge.add_argument("--can-tx-id", type=lambda v: int(v, 0), default=0x0A2,
                        help="CAN id for our tx (default 0x0A2 = ESC rx, "
                             "from decode_link_id(0x520518A2))")
    bridge.add_argument("--can-rx-id", type=lambda v: int(v, 0), default=0x0A3,
                        help="CAN id we listen on (default 0x0A3 = ESC tx)")
    bridge.add_argument("--sim-esc-fix-bad", action="store_true",
                        help="Mark bottom_data_pack byte[28]=0 instead of 1 "
                             "(simulate ESC-not-reached-target fault)")
    bridge.add_argument("--replay-esc-speed", type=float, default=1.0,
                        help="Playback speed multiplier for --replay-esc "
                             "(1.0 = original recording timing)")
    bridge.add_argument("--no-replay-loop", action="store_true",
                        help="Play the recording once and stop (default: "
                             "loop forever until Ctrl-C)")
    bridge.add_argument("--replay-only-motor", action="store_true",
                        help="Only replay cmd_set=0x1E frames (skip the "
                             "activation / 0x0E diagnostic / 0x1E/0xEA "
                             "keepalive from the recording)")
    args = parser.parse_args()
    return ClientConfig(
        local_ip=args.local_ip,
        radar_ip=args.radar_ip,
        control_local_port=args.control_local_port,
        control_remote_port=args.control_remote_port,
        v2_local_port=args.v2_local_port,
        sender=args.sender,
        receiver=args.receiver,
        flags=args.flags,
        capture_dir=args.capture_dir,
        sim_recorder=args.sim_recorder,
        plot=args.plot,
        plot_range_m=args.plot_range_m,
        plot_history_sec=args.plot_history_sec,
        plot_refresh_hz=args.plot_refresh_hz,
        plot_wire_window_sec=args.plot_wire_window_sec,
        plot_ground_window_sec=args.plot_ground_window_sec,
        plot_terrain=args.plot_terrain,
        pos_hz=args.pos_hz,
        debug_hz=args.debug_hz,
        time_hz=args.time_hz,
        dump_entries=args.dump_entries,
        send_motor_start=args.send_motor_start,
        motor_start_subid=args.motor_start_subid,
        send_sample_start=args.send_sample_start,
        send_sample_mark=args.send_sample_mark,
        send_data_start_type=args.send_data_start_type,
        send_data_end_type=args.send_data_end_type,
        lat_deg=args.lat,
        lon_deg=args.lon,
        pos_x_m=args.pos_x_m,
        pos_y_m=args.pos_y_m,
        pos_z_m=args.pos_z_m,
        vel_x_mps=args.vel_x_mps,
        vel_y_mps=args.vel_y_mps,
        vel_z_mps=args.vel_z_mps,
        aux_x=args.aux_x,
        aux_y=args.aux_y,
        aux_z=args.aux_z,
        flight_mode=args.flight_mode,
        fm_ramp_sec=args.fm_ramp_sec,
        flight_flags=args.flight_flags,
        gps_valid=args.gps_valid,
        pose_tag=args.pose_tag,
        sim_axis=args.sim_axis,
        sim_amplitude_m=args.sim_amplitude_m,
        sim_period_sec=args.sim_period_sec,
        flight_debug_hex=args.flight_debug_hex,
        rti_history=args.rti_history,
        rti_mode=args.rti or (args.plot and args.send_data_start_type is not None),
        can_bridge=args.can_bridge,
        can_tx_id=args.can_tx_id,
        can_rx_id=args.can_rx_id,
        # --sim-bottom is a deprecated alias for --sim-esc
        sim_esc=args.sim_esc or args.sim_esc_alias,
        sim_esc_fix_ok=not args.sim_esc_fix_bad,
        replay_esc=args.replay_esc,
        replay_esc_loop=not args.no_replay_loop,
        replay_esc_speed=args.replay_esc_speed,
        replay_esc_only_motor=args.replay_only_motor,
    )


def main() -> int:
    config = parse_args()
    print("[cfg] minimal radar client skeleton")
    print(
        f"[cfg] control tx/rx bind={config.local_ip}:{config.control_local_port} -> "
        f"{config.radar_ip}:{config.control_remote_port}"
    )
    print(f"[cfg] v2 rx bind={config.local_ip}:{config.v2_local_port}")
    print(
        f"[cfg] sender=0x{config.sender:02X} receiver=0x{config.receiver:02X} flags=0x{config.flags:02X} "
        f"pos_hz={config.pos_hz} debug_hz={config.debug_hz} time_hz={config.time_hz} "
        f"flight_mode={config.flight_mode}"
    )
    if config.capture_dir:
        print(f"[cfg] capture_base={config.capture_dir}")
    if config.sim_recorder:
        print("[cfg] sim_recorder=on (0x03D7, single recording)")
    if config.plot:
        print(
            f"[cfg] live_plot=on range_m={config.plot_range_m} history_sec={config.plot_history_sec} "
            f"refresh_hz={config.plot_refresh_hz}"
        )
    print(
        f"[cfg] lat={config.lat_deg} lon={config.lon_deg} "
        f"pos=({config.pos_x_m}, {config.pos_y_m}, {config.pos_z_m}) "
        f"vel=({config.vel_x_mps}, {config.vel_y_mps}, {config.vel_z_mps}) gps_valid={config.gps_valid}"
    )
    if config.sim_axis and config.sim_amplitude_m > 0.0:
        print(
            f"[cfg] sim_motion axis={config.sim_axis} amplitude_m={config.sim_amplitude_m} "
            f"period_sec={config.sim_period_sec}"
        )
    if config.send_data_start_type is not None or config.send_data_end_type is not None:
        print(
            f"[cfg] data_req start_type={config.send_data_start_type} end_type={config.send_data_end_type}"
        )
    if config.rti_mode:
        print(f"[cfg] rti_mode=on history={config.rti_history} frames")
    if config.can_bridge:
        print(
            f"[cfg] can_bridge=on iface={config.can_bridge} "
            f"tx=0x{config.can_tx_id:03X} rx=0x{config.can_rx_id:03X}"
        )
    if config.sim_esc:
        print(
            f"[cfg] sim_esc=on (bottom + imu @ 4.3Hz, keepalive/activation/diag @ 0.5Hz) "
            f"fix_ok={config.sim_esc_fix_ok}"
        )
    try:
        client = RadarClient(config)
    except OSError as exc:
        print(f"[err] socket setup failed: {exc}")
        print("[err] ensure the host owns the configured local IP, especially 192.168.8.1 for 40204 reception")
        return 1
    if client.capture_root is not None:
        print(f"[cfg] capture_session={client.capture_root}")
    def stop(signum, _frame):
        client.running = False

    signal.signal(signal.SIGINT, stop)
    signal.signal(signal.SIGTERM, stop)
    try:
        client.run()
    finally:
        stop_sent = client.close()
    return 0 if stop_sent else 1


if __name__ == "__main__":
    raise SystemExit(main())
