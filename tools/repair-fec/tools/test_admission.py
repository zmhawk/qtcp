import pathlib
import tempfile
import unittest

from admission import analyze
from trace_analysis import ACK, RECORD


class TimingTest(unittest.TestCase):
    def test_exclude_ambiguous_and_truncated_events(self):
        def packet(t, seq, ack, size, src, dst):
            return RECORD.pack(
                t, seq, ack, size, 40 + size, 0, src, dst, 0, 0, ACK, 0, *([0] * 8)
            )

        with tempfile.TemporaryDirectory() as work:
            path = pathlib.Path(work)
            (path / "receiver.bin").write_bytes(
                packet(1000, 5, 0, 8, 41000, 24000)
                + packet(2000, 5, 0, 8, 41000, 24000)
                + packet(3000, 13, 0, 8, 41000, 24000)
                + packet(8000, 0, 21, 0, 24000, 41000)
            )
            (path / "events").write_text(
                "1200 R 5 8 128\n2100 R 5 8 128\n4000 R 13 8 128\n"
                "5000 I 13 8 2\n6000 A 21 0 0\n7000 T 0 40 0\n9000 S 0 1 0\n9500 A"
            )
            result = analyze(path)
            self.assertEqual(result["counts"]["ambiguous_or_missing"], 2)
            self.assertEqual(result["counts"]["wire_to_process_samples"], 1)
            self.assertEqual(result["wire_to_process_us_p50_p99_max"], [1] * 3)
            self.assertEqual(result["ack_to_wire_us_p50_p99_max"], [2] * 3)
            self.assertEqual(result["ack_to_syscall_return_us_p50_p99_max"], [3] * 3)


if __name__ == "__main__":
    unittest.main()
