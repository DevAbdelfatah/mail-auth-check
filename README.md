# Mail Auth Check

Check whether anyone can spoof a domain's email. Enter a domain and get a score, a grade and a plain explanation of every problem in its SPF, DMARC, DKIM and MX records, with the fix for each one.

Live: https://devabdelfatah.github.io/mail-auth-check/ (Arabic) and https://devabdelfatah.github.io/mail-auth-check/en/ (English)

## What it checks

- **SPF**: missing or duplicate records, a missing or weak `all` (`+all`, `?all`, none), `ptr`, bad syntax, and the 10 DNS lookup limit counted recursively through `include` and `redirect`, with loop protection.
- **DMARC**: missing or duplicate records, invalid or `none` policy, `pct` below 100, missing `rua`, and a subdomain policy `sp` weaker than `p`.
- **DKIM**: for a selector you enter, whether the key exists, is revoked, is probably 1024 bits or less, or is in test mode.
- **MX**: whether the domain receives mail, or declares a Null MX.

The score starts at 100 and loses points per finding (see `src/lib.js`). Grades: A 90 and above, B 75, C 60, D 40, F below.

## Privacy and limits

The check runs in your browser. It reads public DNS records through DNS over HTTPS (Cloudflare, with Google DNS as fallback), so the domain name you enter is sent to that resolver. Nothing else is sent and there is no server of ours.

It reads published records only. It does not send mail, verify a real signature, or discover DKIM selectors on its own. The score is an estimate from fixed rules, not a security certificate.

## Languages

Arabic (right to left) and English, as separate static pages linked with `hreflang`, with a language switch that remembers your choice.

## Develop

No dependencies. Node 18 or newer.

```bash
node --test tests/lib.test.js   # 16 unit tests, no network needed
python3 build.py                # regenerates index.html and en/index.html from src/ and the i18n text in build.py
```

`src/lib.js` holds the parsing and scoring logic and takes injected DNS resolvers, which is how the tests run offline. `src/app.js` is the page script.

## License

MIT
