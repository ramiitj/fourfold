# Test results, draft 0.1

49 of 49 passed on Python 3.13.18. Regenerate with `python run_tests.py`.

## Use cases

| Test | What it does | Result | |
| --- | --- | --- | --- |
| UC-01 | A person buys an illustration from its maker | within, accepted, settled; file matches the offer | Pass |
| UC-02 | A person's agent books a flight, and asks before going over | without a yes: refused (needed a yes first); with a yes: accepted and settled | Pass |
| UC-03 | An agent with no human owner buys weather data | accepted; the host https://wallet.example answers for it | Pass |
| UC-04 | A news site allows quoting but not training | quote: accepted; train: refused, use not offered | Pass |
| UC-05 | A lab licenses a dataset for training | training use bought on the maker's terms | Pass |
| UC-06 | A consumer remixes a song and becomes a producer | the remix's terms point to the original and to the licence that allowed it | Pass |
| UC-07 | A person is the producer: their own location data | delivery: accepted; advertising: refused; after a day: refused | Pass |
| UC-08 | One agent hires another to review code | hired, delivered, settled | Pass |
| UC-09 | A coding agent installs a package, and it is not the one published | swap found from the two digests; points to the producer | Pass |
| UC-10 | A free public form: only the data the person allowed | name and address: accepted; health: refused. No terms and no money needed | Pass |

## Core rules

| Test | What it does | Result | |
| --- | --- | --- | --- |
| FF-01 | Four entries share one exchange and all are accepted | one exchange id on all four; second action on it rejected: exchange already has an action | Pass |
| FF-02 | People, carriers and adjudicators all have verifiable keys | accepted entry types: A D K M O P R T W | Pass |
| FF-03 | Late filing works for three hours, not for two days, and needs the producer's note | after 3 h: filed, marked late and outside; after 2 days: rejected | Pass |
| FF-04 | A yes lifts the ask-first line, never the limit | 48,000 no yes: outside; 48,000 with yes: within; 70,000 with yes: outside | Pass |
| FF-05 | Two small purchases cannot slip past the line together | first within (12,000 used); second outside | Pass |
| FF-06 | The producer never learns the mandate, the budget or the reasons | two producers, same mandate: nothing in what they hold links the two | Pass |
| FF-07 | A ticket comes at once; the co-signed receipt follows | gate opened on the ticket; receipt verified 9 min later; one co-signature, or one used twice, is not enough | Pass |
| FF-08 | A refusal, a failure, a refund and a silence all give the budget back | budget back to 0 in all four; a refund above what was paid is rejected | Pass |
| FF-09 | Amounts are compared across the action, the response and the outcome | asked 500, accepted 700, settled 900: every step flagged | Pass |
| FF-10 | Only a carrier the producer named can report an outcome | agent's fake 'failed' rejected (signer is not a carrier the producer named); budget unchanged | Pass |
| FF-11 | The full policy must be shown, unaltered | field 'policy' does not match its commitment | Pass |
| FF-12 | A mandate key vouched for only by the agent's own operator stays 'asserted' | operator's own word: asserted, refused; independent passkey check: attested, accepted | Pass |
| FF-13 | A passkey approval is tied to one mandate, one screen and a verified person | valid approval passes; five altered ones fail | Pass |
| FF-14 | Revoking a mandate stops the next action | before: within; after: outside, refused; the operator cannot revoke for the person | Pass |
| FF-15 | An agent that skips the witness is reported by the producer | logged as 'action not registered' against https://agent.example | Pass |
| FF-16 | Every entry is a valid SCITT signed statement | 13 entries: COSE_Sign1, kid, issuer and subject in the protected header, empty unprotected header | Pass |
| FF-17 | A yes for one purchase cannot be used for another | same yes at a higher price: outside; for the real one: within; used twice: outside | Pass |
| FF-18 | Every rule in a mandate is enforced on its own | class, producer, purpose, data, currency, ask-first and expiry: each stops an action by itself | Pass |

## Attacks

| Test | What it does | Result | |
| --- | --- | --- | --- |
| AT-01 | Change any single byte of a signed entry | 1614 altered entries, 0 accepted | Pass |
| AT-02 | Replay an entry | action, terms, outcome and ticket: each works once | Pass |
| AT-03 | Use a key its origin never published, or has retired | key not published by its origin; key retired | Pass |
| AT-04 | Delete a key to disown an old answer | the logged key sighting still proves who signed | Pass |
| AT-05 | Show two people two different logs | co-signer refuses: cosigner-a: log is not consistent with the last checkpoint | Pass |
| AT-06 | Sign as someone else: another agent, another producer | signer is not the one the mandate names; signer is not the producer | Pass |
| AT-07 | Offer another producer's work, or act on the wrong terms | both marked outside the terms | Pass |
| AT-08 | Pay less than the price, or order zero units | 1 instead of 1,000: refused; zero units for nothing: refused | Pass |
| AT-09 | Negative, fractional or foreign amounts | all outside; budget untouched | Pass |
| AT-10 | An agent no one answers for tries to commit money | refused: autonomous not accepted; no one answerable; refused: no one answerable; accepted (only when the producer opts in) | Pass |
| AT-11 | Alter the agent's web request after it is signed | original passes; altered body, path, method, host, agent, or an expired one: all fail | Pass |
| AT-12 | A stranger's ticket, or a ticket for another action | both refused | Pass |

## Properties

| Test | What it does | Result | |
| --- | --- | --- | --- |
| PR-01 | Inclusion and consistency proofs, every log size to 64 | 2,080 inclusion and 2,080 consistency proofs hold; 4,160 false ones fail | Pass |
| PR-02 | The budget matches a separate count over 3,000 random steps | 3,000 steps, 0 differences, never over the limit; 1,665 actions correctly stopped | Pass |
| PR-03 | Deleting the details leaves the log intact | receipt still verifies; the amount cannot be guessed from its hash without the salt | Pass |

## Outside answers

| Test | What it does | Result | |
| --- | --- | --- | --- |
| KA-01 | COSE working group example eddsa-sig-01 | our COSE code verifies the group's published signature | Pass |
| KA-02 | RFC 9421 example B.2.6 (Ed25519) | the RFC's published signature verifies | Pass |
| KA-03 | RFC 8037 key thumbprint | matches Appendix A.3 | Pass |
| KA-04 | Certificate Transparency test tree (8 leaves) | root hash matches the one Certificate Transparency code is tested with | Pass |

## Over HTTP

| Test | What it does | Result | |
| --- | --- | --- | --- |
| NT-01 | A whole exchange against a live witness server | 202, 204 while waiting, 200 with a valid receipt; bad input 400, unknown 404, outage 503 | Pass |
| NT-02 | Time to a ticket | median 0.3 ms, 95th percentile 0.4 ms in one process, network excluded | Pass |
