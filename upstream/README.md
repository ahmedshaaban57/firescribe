# upstream/: same-task inputs and outputs for other tools

Nothing here is another project's code. These are the policies, definitions and configs we wrote so that
Capirca, Aerleon, firewall4, Foomuuri, firewalld and ufw get the same task as polc, plus the .nft files those
tools generated from them (kept as fixtures and evidence), and our own run scripts.

The tools themselves are installed at test time: Capirca 2.0.9 and Aerleon 1.18.0 from PyPI
(requirements-dev.txt), firewalld and ufw from the distro, and unreleased upstream commits through
`tools/fetch_upstream.sh` into `.cache/upstream/` (git-ignored).
