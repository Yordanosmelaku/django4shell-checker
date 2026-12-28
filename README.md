# Django4Shell Checker

Checks whether a Django project is exposed to Django4Shell (CVE-2026-124827), a file write flaw in the GeoDjango RasterField.

Python 3 only, no extra packages.

## What it finds

- Pinned Django versions in requirements files, `poetry.lock` and `uv.lock`
- Models that use `RasterField`
- Forms, serializers and admin classes that may accept input for those models
- Python startup files that an attacker could plant (`--startup-dir`)

## Usage

```bash
python3 django4shell_checker.py /path/to/project
```

Run the tests with `python3 -m unittest`.

## Good to know

- The code is parsed and never executed.
- Custom admin sites and dynamic forms can be missed, so review REVIEW results by hand.
- Some `.pth` startup files are legitimate.

MITRE ATT&CK: T1190, T1546.018

## References

- https://vamisec.com/en/news/django4shell-cve-2026-124827
