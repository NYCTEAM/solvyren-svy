# V12 R3 test record • 2026-12-12

## Observer recovery on public chain data

An isolated observer used a controlled single peer relay. A brief outage recovered from zero peers to one and finalized height advanced from 168778 to 168788. During a longer outage the watchdog recorded zero peers and no progress, restarted its child and reused its database. Restoring connectivity allowed finality to advance from 168790 to 168802. The final observed hash was `0xab1e4942310889e164b1c0f5a8c3e99c66792dcb1ea75e97f6d0ab2710c89ba2`.

This exercises local recovery. Unreachable proof providers, lost history and validator quorum outages can still prevent finalization. Existing installations must adopt the launcher to get supervision.

## Independent pool on isolated V12

A private network namespace ran two development validators and an independent author against a test snapshot. The lab build used the R3 job and seal loop with test activation at height 52. The local SMW/1 TLS client used CPU-generated MX10 tickets with a relaxed share threshold and chain difficulty 4. The node verified the winning seal and the test compared it against the imported block. Submitting the same ticket twice returned accepted and duplicate.

First run with the accounting watermark advanced by the test from finalized RPC data

- Block 52 `0xc4162429b36b5e775c181c76226fcd112983b3913e313f28d1ebfeead2076312`
- Payout in block 54 `0x54394316e7e370e1bbecab4a852902cb67954f02e5c8981a4e02058f9b51beb7`
- Finalized through 56. The miner balance rose from zero to 2.97 test SVY. Of 3 test SVY issued, 0.03 remained accrued as operator fees. One payment remained after restarting settlement.

Second run with seal_rounds.py automatically advancing the accounting watermark

- Block 52 `0x5106d787e38c30519283db46fbf827a1254ee0fcc5acf3606ff521062e181a3c`
- Payout in block 54 `0x4c7eeaa40d4ce398d5fb5c11bc6a20ef1859b2d1237d7ad2d967f96dbf3e595b`
- Finalized through 55. The miner received 2.97 test SVY once. The settlement restart preserved one payment and zero unpaid miner balance.

The test deployment used a lab genesis, development accounts and a local archive RPC. No production payouts, hosted third-party pool, GPU performance, external TLS or operator fee withdrawal were tested. No mainnet validator change is included.

## Local checks

```sh
python3 -B tools/v12/test_supervise.py
python3 -B pool/tests/test_r3_ticket.py
node --test pool/server/ledger.test.mjs
```

The ticket test recomputes the winning proof. These checks do not recreate the private network.
