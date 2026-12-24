# Header-only repair trace diagnosis

See [HANDOFF.md](HANDOFF.md) for SSD results and log paths. Run `python3 -B tools/repair-fec/tools/admission.py DIRECTORY` on a short no-GSO client capture containing `receiver.bin` and `events`. Use v3 captures on both endpoints to separate ACK emission from delivery. Wire arrival alone cannot establish admission. The SSD branch uses traditional renegable SACK.

The timestamps distinguish reactor processing, receive admission, ACK construction, device handoff and completion of the send syscall. A packet can appear on the wire before the syscall returns. Ambiguous repeated tuples are omitted from latency percentiles. The final partially filled capture block can be missing even with zero reported ring drops. Keep instrumentation off for throughput runs.
