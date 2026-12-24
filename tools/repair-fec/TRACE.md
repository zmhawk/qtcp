# Header-only repair trace diagnosis

See HANDOFF.md for the current findings, exact trace locations, reproduction
and next steps. The trace captures only header-derived metadata in isolated
namespaces, not TCP payloads. Use the v3 capture with both receiver egress
ACK/SACK and sender ingress ACK/SACK, not the superseded v1 ingress-only
capture. The analyzer distinguishes data that has appeared on the receiver
wire from data actually acknowledged; neither wire arrival nor a particular
repeated IP ID proves the socket accepted a packet. This matters especially
for controlled irreversible SACK. All traces in the 2026-12-25 diagnosis
verified complete content. The capture tool itself reported zero ring drops;
a few packets may remain in the final partially retired ring block. The
additional observation load makes these diagnostic runs unsuitable for
claiming steady-state throughput improvements.
