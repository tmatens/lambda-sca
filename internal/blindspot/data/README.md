# Blind-spot detector data

## pypi-import-names.json

Maps a Python import name (the directory or module a package installs) to its
PyPI distribution name. The detector uses it two ways: to name a package whose
metadata was stripped (`yaml` is `PyYAML`), and as the set of import names
known to be third-party, which is how small pure-Python packages are told
apart from first-party code.

The list is curated, not complete. A package missing from it is still flagged
if it has structural signs of being third-party (extension modules, a
`py.typed` marker, size).

**Update path.** Add entries by hand when a corpus case or a user report shows
a gap. `TestPyPINamesExist` (CI only, it needs PyPI) checks that every
distribution name exists, so a typo or a renamed project fails the build.
