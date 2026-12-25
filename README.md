# security-headers-action

A GitHub Action that requests one URL, reads its HTTP security headers and gives the response a grade from A to F. Point it at the preview URL of a deploy or at production after a release, and the job fails when a header your site needs has gone missing (a new proxy, a framework upgrade or a CDN rule change can drop them without anyone noticing).

One Python file, standard library only. It also runs as a plain command on any machine with Python 3.8 or newer.

## Use it in a workflow

```yaml
name: security-headers
on:
  push:
    branches: [main]
  workflow_dispatch:
jobs:
  headers:
    runs-on: ubuntu-latest
    steps:
      - id: headers
        uses: blureshot/security-headers-action@v1
        with:
          url: https://example.com
          required-headers: |
            strict-transport-security
            x-content-type-options
            content-security-policy
          min-grade: B
      - run: echo "Grade ${{ steps.headers.outputs.grade }}"
        if: always()
```

The result table goes to the job summary, missing headers show up as warnings, and every reason for failing shows up as an error annotation.

To check a preview deploy, pass the URL your deploy step prints, for example `url: ${{ steps.deploy.outputs.url }}`.

## What is checked

| Header | Points | Full points when | Partial points |
|---|---|---|---|
| `Strict-Transport-Security` | 25 | `max-age` is 180 days or more | shorter `max-age`. Skipped for `http://` URLs |
| `Content-Security-Policy` | 25 | enforced policy, scripts limited to known sources | `'unsafe-inline'` without a nonce or hash, `'unsafe-eval'`, `*` or `https:` in scripts, or only `Report-Only` |
| `X-Content-Type-Options` | 15 | `nosniff` | |
| `X-Frame-Options` | 15 | `DENY` or `SAMEORIGIN`, or CSP `frame-ancestors` | `ALLOW-FROM` |
| `Referrer-Policy` | 10 | `no-referrer`, `same-origin`, `strict-origin`, `strict-origin-when-cross-origin` | `origin`, `origin-when-cross-origin`, `no-referrer-when-downgrade` |
| `Permissions-Policy` | 10 | present | only the old `Feature-Policy` |

The score is the share of points earned, so an `http://` URL is graded out of the remaining 75 points. Grades: A 90 and up, B 75, C 60, D 45, E 30, F below 30.

Version numbers in `Server` or `X-Powered-By` (like `nginx/1.18.0`) are listed in the report but do not change the grade.

## Inputs

| Input | Default | Meaning |
|---|---|---|
| `url` | required | URL to check. `https://` is added when no scheme is given. |
| `required-headers` | `strict-transport-security,x-content-type-options` | Headers that must be present. Empty string to require none. |
| `min-grade` | | Fail when the grade is below this letter. |
| `timeout` | `15` | Request timeout in seconds. |
| `follow-redirects` | `true` | Grade the final response after redirects. `false` grades the first response. |
| `user-agent` | | Custom User-Agent. |

Error responses (404, 500) are graded too, since they often come from a different layer than your pages. A network or TLS error fails the step.

## Outputs

| Output | Meaning |
|---|---|
| `grade` | A to F |
| `score` | 0 to 100 |
| `missing` | comma separated missing headers |
| `report` | full JSON report |

## Run it locally

```bash
python3 security_headers.py https://example.com
python3 security_headers.py https://example.com --min-grade B --required content-security-policy
python3 security_headers.py https://example.com --json
```

Exit codes: 0 passed, 1 a required header is missing or the grade is too low, 2 the URL could not be fetched.

## Scope

This looks at the response headers of the one URL you give it. It does not crawl, does not test cookies or TLS settings, and does not look for vulnerabilities. For a full external scan of a site (open ports, TLS, CMS and known CVEs) see [Secably](https://secably.com/?utm_source=github&utm_campaign=security-headers-action).

## Tests

```bash
python -m unittest discover -s tests
```

## License

MIT
