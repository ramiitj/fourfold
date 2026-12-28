# Live test with NatureGram

On 28 December 2026 we tested Fourfold on a real website, [thenaturegram.com](https://thenaturegram.com). Its [robots.txt](https://thenaturegram.com/robots.txt) says AI may search and cite its pages, but not train on them. An agent asked to use the About page in seven ways. All seven came out right.

Watch the film (1 min 46 s): [fourfold-naturegram-demo.mp4](fourfold-naturegram-demo.mp4), with [captions](fourfold-naturegram-demo.vtt).

| | The agent tried to | Result |
| --- | --- | --- |
| 1 | Read the page and cite it | Allowed; the page was handed over |
| 2 | Train an AI model on it | Refused by the site's rules |
| 3 | Share its owner's exact location | Refused by the owner's limits |
| 4 | Skip the witness | Refused |
| 5 | Use an old ticket again | Refused |
| 6 | Carry on after the owner cancelled | Refused |
| 7 | Pass off an edited record | Caught |

## What was real, and what was not

Real: the website, its page and its AI rules; every request, check and answer, sent between three separate programs; every signature; the log.

Not real, or not yet proved:

- The agent followed a script. No AI model chose what to ask.
- The gate stood in front of the site on a test computer. It is not installed on NatureGram, so the ordinary site is still open to anyone.
- We ran the witness and its two co-signers ourselves. A real witness must be independent.
- NatureGram belongs to Fourfold's authors. This is a first test, not an independent one.
- In test 3 the agent only asked to share a location. No location existed or was sent.
- In tests 4 and 5 the witness was never asked, so those refusals are in NatureGram's signed answers and not in the witness's log.

## Files

| File | What it is |
| --- | --- |
| [results/log.jsonl](results/log.jsonl) | Every event from start to finish, one per line, UTC |
| [results/records.json](results/records.json) | The 18 signed records, the receipt for test 1, and the public keys |
| [results/shots](results/shots) | Pictures the agent took while the test ran. The About page picture is cropped. |
| `witness_app.py` | The witness |
| `gate_app.py` | NatureGram's gate: reads the live rules, checks tickets, fetches the real page |
| `agent_app.py`, `screen.html` | The scripted agent, its seven tests and its screen |
| `check_records.py` | Checks every signature without using any of Fourfold's code |

## Check it, or run it

```
pip install -r requirements.txt
python check_records.py            # checks the saved records: 18 of 18
playwright install chromium
./go.sh                            # runs the test again and writes to run/
```

Each run reads one page and robots.txt from the live site. Please don't run it in a loop.

## Credits

By Venkat Ram Reddy Ganuthula and Roshini Ganuthula. The film uses a computer voice and music made for it. The photo on NatureGram's home page is [Walden Pond, 2010](https://commons.wikimedia.org/wiki/File:Walden_Pond,_2010.jpg) by ptwo, [CC BY 2.0](https://creativecommons.org/licenses/by/2.0/).
