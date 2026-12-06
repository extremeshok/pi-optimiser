## Summary

Describe the change, which tasks/features/scripts were touched, and why.

- Related issue / discussion: #

## Checklist (see AGENTS.md)

- [ ] `bash -n` passes on `pi-optimiser.sh`, `lib/**/*.sh`, `scripts/*.sh`, and `install.sh`
- [ ] `shellcheck --severity=warning --shell=bash` is clean on all source scripts and the built bundle
- [ ] Standalone bundle builds cleanly (`./scripts/build-bundle.sh`) and matches `--version` and `--list-tasks`
- [ ] Debian package builds and validates cleanly (`./scripts/build-deb.sh`)
- [ ] `--dry-run` and `--diff` behaviour verified for any task or feature changes
- [ ] Task IDs remain unchanged; `reboot_required=1` and `backup_file` are used where applicable
- [ ] Documentation updated (`README.md`, `share/man/pi-optimiser.8.md`, `--help`, completions) if flags or tasks changed
- [ ] Zero emoji anywhere in code, docs, templates, or commit messages
- [ ] No prohibited authorship trailers or third-party tool branding in code, docs, commits, or PR text

## Test plan

- [ ] Local syntax and ShellCheck verification
- [ ] Standalone bundle + `.deb` package build and inspection
- [ ] `--dry-run` / `--diff` run against affected tasks or profiles
- [ ] Docker integration suite (`tests/docker/run-tests.sh`) or Raspberry Pi hardware smoke test

## Deferred / Notes

List any deliberately deferred follow-ups, schema migrations, or operator-visible caveats.
