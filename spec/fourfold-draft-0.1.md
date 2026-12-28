# Fourfold: one shared record for every digital exchange

Draft 0.1, 27 December 2026. This is a draft for comment, not a finished standard.

Authors: Venkat Ram Reddy Ganuthula and Roshini Ganuthula

Free to use, change and build on, including commercially. Please credit the authors: section 20 gives the wording.

Licence: text under CC BY 4.0. Code under Apache 2.0. The authors intend to make the Open Web Foundation Agreement 1.0 patent commitment when they sign it; until then it is an intention, not a grant.

## 1. In one page

Someone makes a digital thing: a song, an article, a dataset, a piece of software, a service, a file of their own data. Someone else uses it. That user may be a person, an AI agent working for a person, or an AI agent that works for no one.

Today each side keeps its own log. When they disagree, no log is neutral.

Fourfold gives them one record. There are four players:

- the **producer** makes or owns the thing and sets the terms
- the **consumer** wants to use it, within limits
- the **carrier** completes the exchange: moves the money, the file or the parcel
- the **witness** belongs to none of them. It checks each action as it happens and logs a fingerprint of it

Each player signs only its own part. The witness makes two checks on every action: is it inside what the consumer allowed, and is it inside what the producer offered? The details stay with the players. The public log holds only fingerprints.

Money is optional. Free uses, data sharing and public forms work the same way as purchases.

Words in capitals (MUST, SHOULD, MAY) have the meaning given in RFC 2119 and RFC 8174.

## 2. The players

| Player | Who that can be | What it signs |
| --- | --- | --- |
| Producer | An artist, writer, developer, shop, publisher, lab, government office, a person sharing their own data, or an agent selling its work | T terms, R response |
| Consumer | A person, a delegated agent, or an autonomous agent (section 2.1) | M mandate, C confirmation, V revocation, A action |
| Carrier | A payment provider, marketplace, app store, host, courier or package registry | O outcome |
| Witness | A neutral operator of a transparency service | W ticket, K key sighting, P policy, receipts |

Anyone can be a producer. Anyone can be both: a musician who licenses a sample is a consumer, and becomes a producer when the remix is offered.

One organisation MAY play several parts in an exchange, with one exception: the witness MUST NOT be any other player in the same exchange, or be owned by one.

### 2.1 Three kinds of consumer

| Kind | Who decides | Who signs the action | Who answers for it |
| --- | --- | --- | --- |
| Person | The person | The person's own mandate key | The person |
| Delegated agent | A person or organisation, through a mandate | The agent's operator | The operator if it goes outside the mandate; otherwise the person |
| Autonomous agent | The agent. It has no human owner | The agent's own key | Whoever the mandate names as `answerable`, or no one |

An autonomous agent writes its own mandate. That mandate proves the agent stayed inside limits it published in advance. It does not prove anyone will pay for a mistake. So the mandate MUST say who is answerable, and `none` is an allowed answer. A producer sees that answer before it decides. By default a producer's gate does not accept autonomous agents at all, and refuses money or contracts from any agent that no one answers for.

### 2.2 Helpers

| Helper | What it does |
| --- | --- |
| Operator | Runs a delegated agent. Signs its actions with the key it uses for Web Bot Auth |
| Attester | Runs the screen where a person approves a mandate, or hosts an autonomous agent. Signs B, which vouches for a mandate key |
| Co-signer | An independent organisation that signs the log's checkpoint only if the log has just grown and nothing in it changed |
| Adjudicator | An ombudsman, card network, platform or court. Signs D, a finding |

## 3. How an exchange works

1. **Terms.** The producer signs what it offers: the thing, the permitted uses, the price (which may be zero) and the end date.
2. **Mandate.** The consumer signs what may be done: which kinds of action, with whom, for what purpose, up to what amount, sharing which data, and when to ask first.
3. **Action.** The person, or their agent, signs one exact action and sends it to the witness.
4. **Ticket.** The witness checks the action against the mandate and the terms and returns a signed ticket at once: *within* or *outside* for each.
5. **Response.** The producer looks at the ticket, accepts or refuses, and signs what it received and what it delivered.
6. **Outcome.** If a carrier was involved, it signs what was paid, delivered, failed or refunded.
7. **Receipt.** Within ten minutes, the witness adds the entries to its log. Co-signers sign the new checkpoint. Anyone holding an entry can now prove it was logged.

Steps 1 and 2 happen once and serve many exchanges. A producer that has not published terms can still take part; the ticket then says the terms are *not stated*.

## 4. Entries

Every entry is a SCITT signed statement (RFC 9943): a COSE_Sign1 message (RFC 9052), tag 18, signed with Ed25519 (COSE algorithm -19).

### 4.1 Header

The protected header carries:

| Label | Content |
| --- | --- |
| 1 | algorithm: -19 |
| 3 | content type: `application/fourfold-entry+cbor` |
| 4 | key id: the SHA-256 JWK thumbprint of the signing key |
| 15 | CWT claims: 1 issuer, 2 subject, 6 time signed, and 8 the public key itself when the signer has no web address |
| `ff` | `v` version, `type`, `prev` id of the entry this one follows, `nonce`, `ckpt` last checkpoint the signer saw (optional) |

The unprotected header MUST be empty when an entry is submitted. An entry's id is the SHA-256 of its bytes.

The subject of A, W, R and O entries is the exchange id. All entries of one exchange share it. An exchange has exactly one A.

### 4.2 Payload: commitments

The payload is a CBOR map from each field name to a commitment. A commitment is the SHA-256 of an *opening*, and an opening is the CBOR array `[salt, name, value]` with a random salt of at least 16 bytes.

The signature covers the commitments. So a witness can verify a signature before any field is revealed, and a player can later reveal one field without revealing the rest. A verifier hashes the opening bytes exactly as received.

### 4.3 Entry types

| Type | Signed by | Follows | Fields |
| --- | --- | --- | --- |
| T terms | producer | nothing | `artefact` {id, digest}, `derived_from`, `policy` {grants, conditions, carriers, expires} |
| M mandate | consumer's mandate key | nothing | `authority`, `operator`, `answerable`, `home_witness`, `policy` {classes, producers, purposes, limit, ask_above, currency, ask_first, data, expires} |
| B binding | attester | nothing | `key`, `method` (passkey, host or account) |
| C confirmation | mandate key | M | `proposal`, `decision` |
| V revocation | mandate key | M | none |
| A action | person, operator or autonomous agent | T, or nothing | `mandate_ref`, `proposal_salt`, `class`, `purpose`, `producer`, `artefact`, `units`, `amount`, `currency`, `data_shared`, `request_digest`, `agent` |
| W ticket | witness | A, R or O | on A: `mandate`, `terms`, `authority`, `answerable`, `assurance`, `late`, `reasons`, `ledger_after`, `log_by`; on R and O: `flags`, `ledger_after`, `log_by` |
| R response | producer | A | `request_digest`, `status` (accepted, refused), `witness_status`, `amount`, `currency`, `carrier`, `delivered_digest` |
| O outcome | carrier or producer | A | `status` (settled, delivered, failed, refunded), `amount`, `currency`, `ref` |
| D finding | adjudicator | A | `finding` |
| K key sighting | witness | nothing | `kid`, `pub`, `seen` |
| P policy | witness | nothing | the registration policy in force |

Amounts are whole numbers in the smallest unit the parties agree for the currency. They MUST NOT be negative or fractional.

### 4.4 Classes and purposes

A class says what kind of action it is. The first set is `access`, `buy`, `subscribe`, `hire`, `submit`, `share`, `send`, `publish` and `change`. A purpose says what the thing will be used for, such as `display`, `quote`, `train`, `remix`, `install`, `travel` or `delivery`. Both lists are open. A producer SHOULD reuse terms from its existing licence, such as RSL or AIPREF categories, where they fit.

### 4.5 Where a thing came from

`derived_from` lists the works a thing builds on. Each item is the source's id, the id of its terms entry, and the id of the action that licensed it. This records a claim and where to check it. It does not prove that nothing was left out. It can point to C2PA Content Credentials for detail about the file itself.

## 5. What the witness checks

### 5.1 Every entry

The witness MUST reject an entry unless:

1. The signature verifies, and the key belongs to the issuer (section 8).
2. The signing time is within 120 seconds of the witness's clock, or the late filing rules apply (section 7.2).
3. The same key has not used the same nonce before.
4. The entry it follows is registered and is of the right type.

### 5.2 Every action

The submitter opens the action's fields and the **whole** `policy` of the mandate to the witness, and the terms' `artefact` and `policy` if there are terms. A missing or altered field MUST be rejected.

The witness MUST check that the signer is the one the mandate names: the operator for a delegated agent, the mandate's own key for a person or an autonomous agent. Then it makes two checks.

**Inside the mandate?** The action is outside if any of these is true: the mandate is revoked or expired; the class, producer, purpose, data or currency is not allowed; the running total would pass `limit`; or a yes was needed and none was given.

A yes is needed when the class is in `ask_first`, or when the running total would pass `ask_above`. A yes MUST NOT lift `limit`.

A yes is given to one exact proposal: the SHA-256 of the CBOR array of a salt and the action's class, purpose, producer, artefact, units, amount, currency, data and request digest. If any of them changes, the yes does not apply. A yes works once.

**Inside the terms?** The action is outside if the terms are from another producer, for another artefact or expired; if the use was not offered; or if the amount is not the price times the units. A grant with no fixed price accepts any amount.

The witness signs a ticket with both answers. An action that is outside is still logged. The witness records it; the producer decides what to do.

### 5.3 Every response and outcome

The witness compares them with the action and lists any mismatch as a flag:

- *request differs*: the producer received something other than what was signed
- *amount differs*: the producer accepted a different amount
- *more settled than accepted*, *settled without an accepted response*, *settled without a reservation*, *currency differs*

Only the producer named in the action can respond. Only the producer, a carrier named in its terms or a carrier named in its response can report an outcome. Without that rule, an agent could report a false failure and free up its own budget.

## 6. Tickets and receipts

A checkout cannot wait for a log to be merged and co-signed. A dispute should not rest on one company's word. So there are two proofs.

| | Ticket | Receipt |
| --- | --- | --- |
| When | At once | Within 10 minutes |
| What it is | A signed W entry | An RFC 9942 inclusion receipt, under a checkpoint with at least two independent co-signatures |
| Trust needed | The witness | The witness or the co-signers |
| Used for | Letting an action through | Settling a dispute |

A ticket carries `log_by`, the time by which its entries will be in the log. A ticket with no matching receipt after that time is signed evidence that the witness failed. Certificate Transparency works the same way.

A co-signer MUST check that the new checkpoint is consistent with the last one it signed (RFC 9162) before signing. It MUST refuse if it is not.

## 7. The gate

A producer publishes a gate at `/.well-known/fourfold`, with one rule per class of action:

| Setting | Meaning |
| --- | --- |
| `ticket` | whether a ticket is required |
| `accept` | which kinds of consumer are accepted |
| `assurance` | `asserted`, or `attested` if an independent attester must have vouched for the mandate key |
| `if_down` | `refuse` or `proceed` when the witness does not answer |
| `accept_unanswerable` | whether to accept money or contracts from an agent no one answers for. Off unless set |

The default is: ticket required, people and delegated agents accepted, refuse if the witness is down.

A producer MUST check that the ticket is signed by a witness it trusts, is for this exact action, is less than 120 seconds old and has not been used before.

### 7.1 Skipping the witness

A producer that does not require tickets can still be protected after the fact. It can report an action that was never registered. The witness checks both signatures and logs *action not registered* against the agent's operator. If the producer neither requires a ticket nor reports, a skipped witness goes unseen.

### 7.2 When the witness is down

If the gate says `proceed`, the producer signs R with `witness_status` *unavailable*. The action can then be filed for up to 24 hours, but only together with that signed note. The witness checks it as usual and marks it *late*.

## 8. Keys

**Players with a web address** (producers, operators, carriers, attesters, adjudicators) publish their keys at that address. Operators use their Web Bot Auth key directory. The first time a witness sees a key it fetches it over HTTPS and logs a K entry with the key itself. If the player later deletes the key, the K entry still proves whose signature it was. A retired key cannot sign new entries. A witness SHOULD fetch key sets again at least daily.

**Players without one** (people and autonomous agents) use a self-certifying key. The issuer name is the key's thumbprint (RFC 9278), and the key travels in the entry. A person SHOULD use a fresh key for every mandate, so mandates cannot be linked.

A self-certifying key proves that the same key signed. It does not prove there is a person behind it. An operator could make one up. So the witness reports the assurance level:

- *asserted*: nobody independent has vouched for the key
- *attested*: an attester that is not the operator has signed a B entry for it

**Passkeys** fit here. A passkey belongs to one website, so it belongs to the attester's approval screen, not to each producer. The person approves the mandate with the passkey. The challenge is the SHA-256 of the text `fourfold/0.1 mandate` followed by the mandate's id. The attester checks the assertion, including that the person was verified, and signs B.

## 9. The budget

Each mandate names one home witness. Every action under the mandate goes there, so one running total covers all producers.

| Event | Effect |
| --- | --- |
| Action inside the mandate, with an amount | The amount is reserved |
| Producer refuses, or carrier reports failure | The reservation is released |
| Carrier reports settlement | The reservation is replaced by the amount actually paid |
| Refund | The refunded amount is given back. It cannot exceed what was paid |
| No answer for 7 days | The reservation lapses |
| Action outside the mandate | Nothing is reserved. If it is paid anyway, the payment counts and is flagged |

The running total goes only to the consumer's side. The ledger is deleted 30 days after the mandate expires.

## 10. Who sees what

| | Consumer side | Producer | Carrier | Witness | Public log |
| --- | --- | --- | --- | --- | --- |
| Terms | yes | yes | if shown | yes | fingerprint |
| Mandate policy and limits | yes | no | no | yes, during the check | fingerprint |
| Which mandate an action belongs to | yes | no | no | yes | no |
| Producer, thing, amount, purpose | yes | yes | its own part | yes | fingerprint |
| Running total and reasons | yes | no | no | yes | fingerprint |
| Prompts, chats, agent reasoning | consumer side only | no | no | no | no |

The witness sees who is dealing with whom, for what and for how much. This is a real cost. It is the price of checking an action against both sides' rules.

A witness MUST NOT use what it sees for anything else. It MUST discard opened fields after the check, except those it needs to compare later entries: the producer, the amount, the currency, the request digest and the running total. These go when the ledger goes. The code in this package keeps the signed entries in memory and does not implement storage or deletion.

In the reference code, a mandate cannot be linked across producers from what they are given: each action carries a fresh commitment to the mandate. An operator's key is the same everywhere, and network addresses and timing can still reveal links.

Deleting an opening makes its commitment practically impossible to read, and the log still verifies. Whether that satisfies a legal right to erasure depends on the law and the facts. Take legal advice.

## 11. Disputes

A party gives the adjudicator its entries, the receipts and only the openings that matter. The adjudicator checks signatures, receipts and digests. These are starting points, and any of them can be rebutted:

| The record shows | It points to |
| --- | --- |
| Outside the mandate, delegated agent | The agent's operator |
| Outside the mandate, autonomous agent | Whoever is named answerable, or no one |
| Outside the mandate, and accepted with that ticket in hand | Also the producer |
| Outside the terms | The consumer side |
| The delivered file is not the one in the terms | The producer |
| More settled than accepted | The carrier |
| Request digests differ | Undecided. Compare the signed web request with both digests |
| Inside the mandate and the terms | The consumer's own instruction |
| No registered action, although a ticket was required | The agent's operator |

A player that never agreed to use Fourfold loses nothing by not signing. None of this has legal force until a contract, network, regulator or court gives it some.

## 12. Use cases

Each of these runs as a test in the package.

| Use | Producer | Consumer | Carrier | Test |
| --- | --- | --- | --- | --- |
| Buying an illustration | illustrator | person | payment provider | UC-01 |
| Booking a flight | airline | delegated agent | payment provider | UC-02 |
| Buying weather data | data service | autonomous agent | payment provider | UC-03 |
| Quoting an article, but not training on it | news site | delegated agent | none | UC-04 |
| Licensing a dataset for training | archive | delegated agent | payment provider | UC-05 |
| Remixing a song | musician, then remixer | person | payment provider | UC-06 |
| Sharing your own location | you | delivery company's agent | none | UC-07 |
| Hiring another agent | reviewing agent | delegated agent | payment provider | UC-08 |
| Installing a software package | developer | coding agent | none | UC-09 |
| Filling in a public form | government office | delegated agent | none | UC-10 |

## 13. Threats

| Threat | Defence | What is left |
| --- | --- | --- |
| Forged or altered entry | Signatures, published keys | A stolen key signs valid entries until it is retired |
| Replay | Nonces, time window, one action per exchange, single-use tickets | None known |
| Agent hides part of the mandate | Whole policy opened and checked against the signed commitment | None known |
| Agent reuses a yes for something else | The yes names one exact proposal and works once | None known |
| Spending split across producers | One home witness, one running total | Works only where the witness is used (section 7.1) |
| Agent invents a person | *Asserted* or *attested* on every ticket | An attester that lies, or that secretly works with the operator |
| Agent frees its budget with a false outcome | Only named carriers can report | A carrier or producer that colludes with the agent |
| Producer delivers something else | Digest in the terms and in the response | Needs a producer that signs truthfully, or a consumer that keeps the file |
| Backdated late filing | Needs the producer's signed note, within 24 hours | An agent and a producer that collude |
| Two versions of the log | Co-signers check consistency | Collusion by the witness and enough co-signers |
| Witness issues a ticket and never logs it | `log_by` in the signed ticket | Detected afterwards, not prevented |
| Agent is tricked while inside its mandate | Record shows the action was allowed | The loss stands. Tight limits are the defence |

## 14. What Fourfold cannot do

- Make a dishonest player honest. It records what they signed.
- Prove that a mandate is what the person really wanted.
- See an action that neither side reports.
- Stop someone misusing a thing after it has been delivered. It proves what use was agreed.
- Prove that a producer owns what it offers. It proves who made the claim, and when.
- Make an autonomous agent pay. It shows in advance that no one will.
- Protect against every player colluding.

## 15. Web interface

A witness serves the SCITT reference API (RFC 10103) and three additions.

| Request | Purpose |
| --- | --- |
| `POST /entries` | Register an entry that needs no openings. Returns 202 with a location |
| `GET /entries/{id}` | 204 while waiting, then 200 with the receipt |
| `GET /.well-known/scitt-keys` | The witness's keys |
| `POST /fourfold/register`, `check`, `respond`, `settle` | Submit an entry with its openings. The last three return a ticket |
| `GET /fourfold/checkpoint` | The latest co-signed checkpoint |

Openings MUST be sent over HTTPS. An agent's request to a producer SHOULD carry an HTTP Message Signature (RFC 9421) in the Web Bot Auth profile, made with the same key that signed the action and covering the body's digest.

**Names not yet registered.** `/.well-known/fourfold` and `application/fourfold-entry+cbor` are placeholders until they are registered with IANA. The header label `ff` is a text label and needs no registration.

## 16. Conformance

A witness conforms if it passes tests FF-01 to FF-18, AT-01 to AT-09, PR-01 to PR-03 and the test vectors. A producer conforms if it publishes its keys and gate, applies section 7 and signs responses. An operator conforms if it registers every action before acting and opens the whole mandate policy.

`vectors/vectors.json` holds 21 fixed cases as exact bytes, with the expected answer to each: valid and altered entries, receipts and verdicts.

## 17. Paying for the witness

This section is a proposal, open for comment. A record nobody pays for will not last, and a witness paid by one side is not neutral.

- Checking a receipt is free for everyone.
- The party that requires tickets pays for them, at one flat price per ticket.
- The price MUST NOT depend on the answer.
- A witness publishes its prices, owners and largest customers.
- At least two unrelated witnesses should exist before any producer makes tickets compulsory.

Each player has a reason to join. Producers get proof of the use that was agreed. People get a limit that is checked by someone other than the agent's maker. Operators get proof that they stayed inside their instructions. Carriers get fewer arguments to settle by hand.

## 18. Related work

Fourfold builds on RFC 9943 (SCITT), RFC 9942 (COSE receipts), RFC 10103 (SCITT reference APIs), RFC 9052 (COSE), RFC 9162 (Certificate Transparency), RFC 9421 (HTTP Message Signatures) and WebAuthn. Web Bot Auth is still an IETF working group draft (draft-ietf-webbotauth-httpsig-protocol).

Most of the parts are not new. These are the closest works we found on 27 December 2026. We read most of them in summary only, so corrections are welcome.

| Work | What it covers | How Fourfold differs |
| --- | --- | --- |
| AP2 0.2; Verifiable Intent | Signed checkout and payment mandates, and receipts, for agent payments | Adds a witness, the producer's terms and uses with no payment. An AP2 mandate can be carried by digest |
| draft-romo-scitt-agentic-commerce-receipts | SCITT receipts for agent commerce | The log checks each action, and more than one player signs |
| draft-hulea-wimse-agent-mandate | Agent mandates with cumulative budgets | The budget is kept by one witness for all producers |
| draft-mih-agent-bilateral-attestation; draft-mih-agent-settlement-records | Both sides of an action or payment sign their own half | Adds a neutral check at the time of the action |
| draft-xg-payment-dispute-profile | Dispute evidence for card payments | Not limited to cards; checks before, not only after |
| Notarized Agents (arXiv 2606.04193) | The receiving service signs and logs what it received | Adds the mandate, the terms and the outcome |
| draft-nelson-agent-delegation-receipts; Mandato (arXiv 2608.14074) | User-signed authority checked before each agent action | Adds the producer's side and an outside witness |
| RSL 1.0; draft-wallace-aipref-grant-binding | Machine-readable licence terms and signed grants | Records whether a use matched the terms. RSL terms can be the source of a T entry |
| Aegon (arXiv 2604.06693); FORA | Licensed content access for AI agents with a ledger or signed receipts | Covers the consumer's limits as well as the licence, and uses other than content |
| C2PA Content Credentials | Where a file came from and how it was edited | Records the exchange, not the file's history |
| draft-noa-scitt-ai-agent-receipt; draft-emirdag-scitt-ai-agent-execution; draft-sahu-agent-action-receipts; draft-sharif-agent-audit-trail; draft-farley-acta-signed-receipts; draft-maintainer-1f916-agent-record; draft-kumaresan-counter-sign | Receipts, logs and approvals for agent actions | Joins several players in one checked record |

What we have not found elsewhere is the combination: a neutral witness that checks every action against both the consumer's mandate and the producer's terms as it happens, and keeps one budget across all producers.

**Patents.** We have done a limited patent search, not a full one, and no lawyer has reviewed it. It turned up other filings in this area, including three United States patents assigned to Citibank. One (12,587,490) covers AI agents checking requests to use digital content against stored policies. The other two (12,592,897 and 12,621,253) cover managing AI agents' resources. The SCITT working group page lists intellectual property disclosures on some related drafts. Anyone planning to build on this should get legal advice.

## 19. Open questions

1. Who should run the first two witnesses, and who should co-sign?
2. Can a witness check an action without learning the producer or the amount? Zero-knowledge proofs may help, at a cost.
3. How should a mandate move to another home witness if the first one closes?
4. What should `answerable` require of an autonomous agent: a deposit, insurance, a registered host?
5. Which classes and purposes should be shared by everyone?

## 20. Credit and citation

Copying or adapting this text requires credit to the authors (CC BY 4.0). Redistributing the code requires keeping its copyright and NOTICE files (Apache 2.0). If you write your own implementation from this specification, we ask you to credit it too, in your documentation or credits page:

> Based on Fourfold by Venkat Ram Reddy Ganuthula and Roshini Ganuthula.

To cite it in a paper:

Ganuthula, V. R. R., & Ganuthula, R. (2026). *Fourfold: one shared record for every digital exchange* (Draft 0.1, 27 December 2026). CC BY 4.0.
