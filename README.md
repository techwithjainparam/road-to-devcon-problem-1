# Road To Devcon II — Problem 1: The Advance That Never Shows Up

A minimal Solidity + Foundry escrow contract that holds a collector's advance
("commission") until an artisan delivers the work, with an explicit timeout
refund path and a neutral-arbiter dispute flow.

## Problem statement

Artists (artisans) and collectors agree on commissions, but advances often never
get paid out. This contract fixes that with an on-chain escrow that:

1. Holds funds before work begins.
2. Only releases after confirmed delivery.
3. Updates state before any external transfer (checks-effects-interactions)
   plus a reentrancy guard, so a commission can never be drained twice.
4. Provides an explicit timeout refund path.
5. Keeps disputes unresolvable by the collector or artisan alone.
6. Treats the actual value sent (`msg.value`) as the authoritative commission.
7. Makes terminal states irreversible — the same commission can never be
   released or refunded twice.
8. Contains no credentials, private keys, API keys, or authenticated URLs.

## Roles

| Role      | Who                       | Powers                                                        |
|-----------|---------------------------|---------------------------------------------------------------|
| `collector`| The paying buyer          | `fund()` an advance, `confirmDelivery` (release), raise a dispute, `refund()` after timeout |
| `artisan` | The creating artist       | `confirmDelivery()` to mark work delivered, raise a dispute   |
| `arbiter` | Neutral third party       | `resolveDispute()` — the only party that can settle a dispute |

## Commission lifecycle

States: `Active → Delivered → Released | Refunded | Disputed → Resolved`.

```
              collector.fund{value: X}()
                          │
                          ▼
                      ┌─────────┐   artisan.confirmDelivery()   ┌────────────┐
                      │ Active  │ ────────────────────────────► │ Delivered  │
                      └─────────┘                                └────────────┘
                       │  ▲                                          │
        after timeout  │  │                                          │ collector.release()
        collector.refund()│                                          ▼
                       ▼  │                                      ┌──────────┐ ──► pays artisan
                   ┌─────────┐  payToArtisan=false               │ Released │      (terminal)
                   │Refunded │ ◄──────── arber.dispute...        └──────────┘
                   └─────────┘      (terminal)
                    (terminal)
```

1. **Fund (`Active`)** — The collector escrows the advance. The commission is
   exactly the `msg.value` sent with `fund()`. The contract holds it; nothing is
   released before work begins.

2. **Deliver (`Active → Delivered`)** — The artisan calls `confirmDelivery()`
   when the work is done. Only from here can the collector release the
   commission. Neither party can move funds before this.

3. **Release (`Delivered → Released`)** — The collector calls `release()`. The
   state is set to `Released` and `commission` zeroed **before** the ETH is sent
   (checks-effects-interactions), and a reentrancy guard blocks re-entry. The
   full `msg.value` amount goes to the artisan once, and never again.

4. **Refund (`Active/Delivered → Refunded`)** — If work is never delivered, the
   collector has an explicit refund path, but only after `timeoutDeadline`
   (`block.timestamp >= deadline`). Funds return to the collector once.

5. **Dispute (`Active/Delivered → Disputed → Resolved`)** — Either party can
   raise a dispute. Once disputed, neither `release()` nor `refund()` can run.
   Only the neutral `arbiter` can call `resolveDispute(bool payToArtisan)` to
   pay the artisan or refund the collector. Resolution is terminal, so the
   commission cannot be paid twice.

## Safety properties

- **CEI + ReentrancyGuard**: every mutating function updates state before the
  external `.call`, and a `nonReentrant` guard is applied. A malicious
  beneficiary contract that tries to re-enter `release()` during payout is
  blocked (`testReentrantReleaseIsBlocked`).
- **Double-payout protection**: `Released`, `Refunded`, and resolved states are
  terminal; `commission` is zeroed on payout, so the same amount can never be
  released/refunded twice.
- **Dispute safety**: neither `collector` nor `artisan` can `resolveDispute`.

## Build & test

```
forge build
forge test -vvv
```

## Files

- `src/CommissionEscrow.sol` — the escrow contract.
- `test/CommissionEscrow.t.sol` — Foundry tests covering all 8 acceptance checks.
