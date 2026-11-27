# RCL4SSR

OpenClash routing configuration and rule sets for personal use.

## Contents

- `Config/RCL4SSR.ini`: rule-set assignments and proxy groups.
- `Config/rule_base.yaml`: base Mihomo configuration.
- `Ruleset/`: domain, IP, and service-specific routing rules.
- `scripts/gfwlist_parser.py`: updates the GFW section in `Ruleset/ProxyGFWlist.list`.

## Use

Import `Config/RCL4SSR.ini` through OpenClash's rule generator. The generated profile also uses `Config/rule_base.yaml` and the rule-set URLs configured in the INI file.

Rules are matched by domain or IP. URL-path and request-header regex rules are not supported by the generated rule providers; use explicit domain rules instead.

Preview GFW list updates before applying them:

```sh
python scripts/gfwlist_parser.py --dry-run
```

## Attribution and license

This project is modified from ACL4SSR and is distributed under the inherited CC BY-SA 4.0 license. See [LICENCE](LICENCE).
