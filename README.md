# Fourfold

**One shared record for every digital exchange.** Draft 0.1, open for comment. Not a finished standard.

By **[Venkat Ram Reddy Ganuthula](https://www.linkedin.com/in/ganuthula)** and **[Roshini Ganuthula](https://www.linkedin.com/in/roshiniganuthula)**

Someone makes a digital thing. Someone else uses it: a person, an AI agent working for a person, or an agent that works for no one. Fourfold gives them one record both sides can check.

| Player | What it does |
| --- | --- |
| Producer | Makes or owns the thing, and sets the terms |
| Consumer | Wants to use it, and sets the limits |
| Carrier | Completes the exchange: the money, the file or the parcel |
| Witness | Belongs to none of them. Checks each step and logs a fingerprint of it |

## See it

- [Website](https://ramiitj.github.io/fourfold/)
- [Introduction](https://youtu.be/QUYuNG2s25A), 1 min 41 s
- [First live test](demo/naturegram), on a real website, thenaturegram.com: a film, the full log, the signed records and the code. Seven tests, all right. Also [on YouTube](https://youtu.be/z9JWTCiCaOI). We ran it ourselves, so it is not independent proof.

## Read and run

- [Specification](spec/fourfold-draft-0.1.md) ([PDF](spec/Fourfold-specification-0.1.pdf))
- [How to run the code](CODE.md)
- [Test results](test-results/results.md): 49 of 49 tests pass, and a second program in another language agrees on all 21 fixed cases. No outside party has reviewed it yet.

## Where it is published

- IETF Internet-Draft: [draft-ganuthula-fourfold](https://datatracker.ietf.org/doc/draft-ganuthula-fourfold/). An individual submission. It is not endorsed by the IETF.
- Zenodo: [10.5281/zenodo.25692547](https://doi.org/10.5281/zenodo.25692547)

## Comment

Open an issue. Attacks, missing use cases and corrections to the related work are the most useful.

## Authors

- **Venkat Ram Reddy Ganuthula** ([LinkedIn](https://www.linkedin.com/in/ganuthula))
- **Roshini Ganuthula** ([LinkedIn](https://www.linkedin.com/in/roshiniganuthula))

## Use it, and credit the authors

Free to use, change and build on, including commercially.

> Based on Fourfold by Venkat Ram Reddy Ganuthula and Roshini Ganuthula.

The specification text in `spec/` is under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Everything else is under [Apache 2.0](LICENSE).
