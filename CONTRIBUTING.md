# Contributing

## Without writing a file

Open an issue with one of the [forms](https://github.com/scoope3/living-off-the-hub/issues/new/choose): a new technique, a detection rule, or a correction or false positive.

Report a malicious repository or account [to GitHub](https://docs.github.com/en/communities/maintaining-your-safety-on-github/reporting-abuse-or-spam), and a vulnerability in GitHub to its [bug bounty program](https://bounty.github.com/). Don't post either one here. Send a vulnerability in LOLHub itself as a [private report](https://github.com/scoope3/living-off-the-hub/security/advisories/new).

## Leave out

Issues and pull requests are public.

- Live addresses. Write `example[.]com`. Only the link to a public report stays as it is.
- Commands that can be run. Describe what they do.
- Files, samples and stolen data.
- Names of accounts, repositories and people, e-mail addresses and wallet addresses. Many accounts belong to victims. Send a correction about one of these as a [private report](https://github.com/scoope3/living-off-the-hub/security/advisories/new).

## A technique

A technique belongs here when a GitHub feature is abused: to reach a person or a tool acting for a person, to get into a project, or to serve an attack that began elsewhere. It needs a source, which is a public report or a Groundwork case. Write one entry per technique, not one per campaign.

1. Fork this repository and copy `templates/technique.yaml` to `techniques/`. Name the file after its `id`.
2. Replace every text that starts with `FILL IN`. `schema.json` says what each value means.
3. Run the check with Python 3.13. It names what is missing or not allowed.

   ```
   python3 -m venv .venv
   . .venv/bin/activate
   python3 -m pip install -r requirements.txt
   python3 check.py --pull-request
   ```

4. Open a pull request.

The template is for an entry based on a public report:

- The report comes first under `references`, with its title. Its host must be in `allowed_link_hosts` in `config.yaml`, and a new host goes into that list in the same pull request.
- Every check under `detection` is `suggested`.
- `seen_in` stays empty, and the entry has no `rules` and no `prevention`.
- The page says "Based on a public report, not verified in a Groundwork case".

### With a Groundwork case

Remove `evidence_source`, set `evidence_level` to `followed`, `seen` or `partly-inferred`, and list the case under `seen_in`. Each sighting can say how the case knows it under `observed`, with one or more of `run`, `read`, `page`, `record` and `reported`. A check marked `seen in cases` names the case as its `basis`, and a `suggested` one has none.

`prevention` is optional. It holds what an organisation can block, allow or switch on, and each item names a case as its `basis`.

### Text

- Say only what the source says, and mark what you concluded. Put what is not known under `limits`.
- Use plain words and full sentences in plain ASCII, and no text copied from other libraries.
- Give a report's `title` only as the source prints it.
- Leave `earliest_public_report` at `not checked yet` unless you opened the source. Use `match: part` for a report that covers only part of the technique.
- Set an ATT&CK number to `checked` only after you compared it with the ATT&CK site.
- `related` works in both directions.
- Set `updated` to the date of your change.

## A detection rule

A rule is shown on the website only after it has been tested on recorded events.

A rule is one Sigma file in `rules/`, named like `some-name.yml`. Its tags say where it belongs, so no entry has to change.

- `tags` name the technique as `lolhub.<id>` and the Groundwork case that shows the behaviour as `groundwork.<case>`. The technique must list that case under `seen_in`, and a technique based on a public report takes no rule. The other tags are ATT&CK tactics and techniques, such as `attack.execution` and `attack.t1059.001`.
- `description` is the sentence that the website shows with the rule. Say what the rule catches and which logs must be switched on.
- `status` says whether the rule was tested. Set `test` only when the rule matched recorded events of the behaviour and stayed quiet on harmless ones. Use `stable` for a rule that has run for a long time without false positives. A rule with `experimental` can be merged, and the website does not show it.
- Its samples are in `tests/samples/`, in a file with the name of the rule and the ending `.yaml`. It lists events that the rule must match under `match` and harmless ones under `no_match`. Write the events for the test and copy none from real logs. The tests run the rule on its samples, and they take away each part of the rule in turn to see that a sample notices it.
- It rests on what a Groundwork case shows, or on recorded runs of the malware.
- It is for the reader's own systems, and does not search GitHub or other public places.
- Only the values inside `detection` may hold command words and program names. Hosts, e-mail addresses, wallets, names and comments are refused in the whole file.
- `author` is `LOLHub`.

The website shows a rule when its status is `test` or `stable`, its samples are in place and `show_detections` is on in `config.yaml`. The rule then stands on the page of its technique and on the Detection page, under Endpoint Artifacts or Network Artifacts by the log it reads. Both pages give its case, log source, level, ATT&CK numbers and status, and `rules/index.json` lists the same for programs.

An entry can still name a rule under `rules`, to give it a sentence of its own. The tags of the rule must then name that entry.

To take rules from another folder with the same layout, run `take_rules.py`. It runs the checks of a pull request, says for each rule why it is refused, and changes nothing until you add `--write`. It edits no entry and removes no file.

```
python3 take_rules.py --from ../detections --cases ../groundwork
python3 take_rules.py --from ../detections --cases ../groundwork --write
```

## After you open a pull request

- GitHub runs `check.py --pull-request` and the tests. To run the tests yourself, install `requirements-test.txt` too and run `python3 -m unittest discover tests`.
- A person reads every change before it is merged. The check knows common patterns and cannot catch everything.
- The website is published from the main branch only.
- The feeds hold only indicators from the Groundwork cases. Nothing from a pull request or an issue is added to them.

For maintainers: a new host in `config.yaml` needs its own look. Confirm that the publisher is real and that the host belongs to it before merging. When an entry from outside names a Groundwork case, compare it with the page of the case, because the check cannot tell whether the case shows the technique.

Text, data and rules are published under [CC BY 4.0](LICENSE-TEXT) and code under the [MIT License](LICENSE). The Git history shows who contributed what, and the pages name no contributors.
