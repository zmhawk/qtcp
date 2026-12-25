# Experimental: irrevocable SACK with retransmission FEC

The default tunnel still uses traditional SACK plus retransmission-only FEC.
This experiment allows both controlled tunnel endpoints to opt into the
irrevocable receipt contract while retaining the exact same authenticated
repair carrier and redundancy policy. This does not add a wire negotiation.
Both peers must be configured consistently. It does not enable SSD transmit
storage for the sparse queue; that configuration is still rejected.

```toml
[defaults]
experimental_traditional_sack = false
fec_enabled = true
# fec_key = "<same 32-byte hexadecimal repair authentication key on both peers>"
```

Only successfully transmitted ordinary repairs contribute source bytes to
the bounded FEC staging queue. Staging owns those bytes independently of
the sparse TCP send cache; early selective release therefore cannot
invalidate already captured sources. Optional repair copies revalidate
their source against current send storage; if absent, they are dropped.
The decoder continues to admit only actual receive gaps after validating
the authenticated frame, and ordinary retransmission is unchanged.

The combined regression serializes real authenticated FEC control packets.
It delivers one ordinary repair, selectively acknowledges that source and
proves its send-storage block is released before the parity frame is
emitted. It then recovers the missing first repair, verifies the complete
payload, and rejects tampered frames. The traditional tiered-storage
regression continues to exercise the same carrier.
