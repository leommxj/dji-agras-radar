"""Offline DUML V1 recorder regression tests."""

import io
import json
import os
import sys
import unittest
from contextlib import contextmanager, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, mock_open, patch

import radar_min_client as radar


PEER = ("192.168.8.2", 50007)
NAME = bytes.fromhex("55100456781d2a0f4003d70109009d51")  # cap1, seq 3882
NAME_ACK = bytes.fromhex("551304031d782a0fc003d7010900000100f7da")
CREATE = b"\x01\x01\x01RD0001.DAT" + bytes(256)


def request(payload, seq=1, flags=0x40, sender=0x78, receiver=0x1D, msg_id=0x03D7):
    return radar.build_v1_frame(msg_id, payload, seq, sender, receiver, flags)


def ack(body_hex, seq):
    return radar.build_v1_frame(0x03D7, bytes.fromhex(body_hex), seq, 0x1D, 0x78, 0xC0)


class RecorderTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name)

    @contextmanager
    def client(self, *args):
        with (
            patch.object(sys, "argv", ["radar_min_client.py", *args]),
            patch.dict(os.environ, HOME=str(self.home)),
            patch.object(radar.socket, "socket", side_effect=[Mock(), Mock()]),
            patch.object(radar.time, "sleep"),
            redirect_stdout(io.StringIO()),
        ):
            client = radar.RadarClient(radar.parse_args())
            try:
                yield client
            finally:
                client.close()

    def exchange(self, client, packet, reply=None, peer=PEER):
        send = client.control_sock.sendto
        send.reset_mock()
        client.handle_v1_datagram(packet, peer)
        if reply is None:
            send.assert_not_called()
        else:
            send.assert_called_once_with(reply, peer)

    def test_disabled_by_default(self):
        with self.client() as client:
            self.exchange(client, NAME)
        self.assertEqual(list(self.home.iterdir()), [])

    def test_interleaved_name_retry(self):
        with self.client("--sim-recorder") as client:
            self.exchange(client, NAME, NAME_ACK)
            second = request(bytes.fromhex("010900"), 3883)
            self.exchange(client, second, ack("010900000200", 3883))
            self.exchange(client, NAME, NAME_ACK)

    def test_retries_and_independent_local_index(self):
        with self.client("--sim-recorder") as client:
            self.exchange(client, NAME, NAME_ACK)
            cases = [
                (CREATE, "01010100"),
                (CREATE[:-1] + b"\x01", "01010100"),
                (bytes.fromhex("010100") + bytes(256), "01010000"),
                (bytes.fromhex("01040109033412785601") + bytes(256), "0104010034127856"),
                (bytes.fromhex("01040100003512785600"), "0104010035127856"),
                (bytes.fromhex("010a000903"), "010a00000903"),
                (bytes.fromhex("010a000000"), "010a00000000"),
            ]
            for seq, (payload, body) in enumerate(cases, 3883):
                with self.subTest(seq=seq):
                    self.exchange(client, request(payload, seq), ack(body, seq))
            for size in (1, 984):
                self.exchange(client, request(b"\x01\x02\x00" + bytes(size), flags=0))
            # Terminal block 4777 from the RD2484R bench capture.
            self.exchange(client, bytes.fromhex("55170438781d8d774003d70104010100a912000000ae80"),
                          bytes.fromhex("551504a91d788d77c003d701040100a91200004f34"))
        self.assertEqual(list(self.home.iterdir()), [])

    def test_ignore_unrelated_or_invalid_requests(self):
        name = bytes.fromhex("010900")
        with self.client("--sim-recorder") as client:
            self.exchange(client, NAME, peer=("192.168.8.3", PEER[1]))
            self.exchange(client, NAME, peer=(PEER[0], 50008))
            for packet in (
                NAME[:-1] + b"\0",
                request(name, sender=0x18), request(name, receiver=0x03),
                request(name, flags=0xC0), request(name, flags=0),
                request(name, msg_id=0x03D6), request(name + b"\0"),
                request(b"\x02\x09\0"), request(b"\x01\x07\0"), request(b""),
                request(CREATE[:-1]), request(CREATE.replace(b"RD", b"XX")),
                request(b"\x01\x04\x01" + bytes(6)),
                request(b"\x01\x04\x01" + bytes(264)),
                request(b"\x01\x04\0" + bytes(7)),
                request(b"\x01\x0a\0\0"),
            ):
                with self.subTest(header=packet[:24].hex(), length=len(packet)):
                    self.exchange(client, packet)

    def test_capture_preserves_every_attempt_and_ack(self):
        raw = request(b"\x01\x02\x00raw", 3883, flags=0)
        with self.client("--sim-recorder", "--capture-dir", str(self.home)) as client:
            for _ in range(6):
                self.exchange(client, NAME, NAME_ACK)
            self.exchange(client, raw)
            path = client.capture_root / "recorder/rpc_03d7.jsonl"
        records = [json.loads(line) for line in path.read_text().splitlines()]
        expected = [("rx", 3882, NAME), ("tx", 3882, NAME_ACK)] * 6 + [("rx", 3883, raw)]
        actual = [(r["dir"], r["seq"], bytes.fromhex(r["frame_hex"])) for r in records]
        self.assertEqual(actual, expected)
        for record in records:
            self.assertGreater(record["ts"], 0)

    def test_capture_directory_unavailable(self):
        blocked = self.home / "file"
        blocked.touch()
        with self.client("--sim-recorder", "--capture-dir", str(blocked)) as client:
            self.exchange(client, NAME, NAME_ACK)

    def test_capture_write_failure_does_not_drop_acks(self):
        output = mock_open()
        output.return_value.write.side_effect = OSError("disk full")
        with (
            patch.object(Path, "open", output),
            self.client("--sim-recorder", "--capture-dir", str(self.home)) as client,
        ):
            self.exchange(client, NAME, NAME_ACK)
            self.exchange(client, NAME, NAME_ACK)
        output.return_value.write.assert_called()


if __name__ == "__main__":
    unittest.main()
