#!/usr/bin/env python3
"""Run cargo-mutants over nauth, see "Mutation testing" in AGENTS.md.

Usage: scripts/mutants.py [--diff] [cargo-mutants arguments]

  --diff   mutate only the lines of `src` that this branch changes against MUTANTS_BASE, or only
           those that MUTANTS_COMMITS change

Environment:
  MUTANTS_JOBS      mutants tested at once, 4 by default. Each job builds every dependency in a
                    copy of the tree. Not used with `--in-place`, which tests one mutant at a
                    time in this tree and its `target` directory.
  MUTANTS_BASE      the ref --diff compares with, origin/main by default
  MUTANTS_COMMITS   a commit or a range such as `HEAD~3..HEAD`, whose changes --diff takes in
                    place of the branch's. The lines are looked for in the working tree, so
                    the range should end at HEAD.
  MUTANTS_COMMENTS  what to do with a mutant that a comment names: `skip` or `check`

A `mutants-equivalent` comment names a survivor that no test can catch, and a `mutants-timeout`
comment a mutant that hangs the tests, see `scripts/mutants_equivalent.py`.

  skip    does not run the mutants that either kind of comment names. The default with --diff.
  check   runs them. A survivor is then left out of the result where a `mutants-equivalent`
          comment names it, and a timeout where a `mutants-timeout` comment does, and a mutant
          that was caught although a `mutants-equivalent` comment names it is listed. The
          default without --diff.

The exit status is 3 if a mutant that no comment accounts for timed out, otherwise 2 if one
survived, and those are listed in `unexplained-timeout.txt` and `unexplained.txt`. It is 0 when
--diff finds no change in `src`, or no mutant in the lines that changed.
"""

from __future__ import annotations

import os
import subprocess
import sys
from collections.abc import Mapping
from pathlib import Path

import mutants_equivalent

ROOT = Path(__file__).resolve().parent.parent
# the code that is mutated, and where the comments that name mutants are looked for
SOURCE = 'src'
DIFF = Path('target/mutants.diff')


def main(argv: list[str], env: Mapping[str, str]) -> int:
    os.chdir(ROOT)
    diff_mode, args = split_mode(argv[1:])
    try:
        comments = comments_mode(env.get('MUTANTS_COMMENTS'), diff_mode)
        diff = None
        if diff_mode:
            diff = DIFF
            revisions = diff_revisions(env.get('MUTANTS_COMMITS'), env.get('MUTANTS_BASE'))
            if not write_diff(revisions, diff):
                print(f'nothing in {SOURCE} changes in {revisions}')
                return 0
        args = arguments(env.get('MUTANTS_JOBS') or '4', diff, args)
        if comments == 'skip':
            regexes = mutants_equivalent.exclusions([SOURCE])
            args = [arg for regex in regexes for arg in ('-E', regex)] + args
            print(
                f'not running the {len(regexes)} mutations that comments name, MUTANTS_COMMENTS=check runs them',
                file=sys.stderr,
            )
    except (UsageError, mutants_equivalent.ReadError) as e:
        print(f'error: {e}', file=sys.stderr)
        return 1

    out = output_dir(args, env) / 'mutants.out'
    before = result_stamp(out)
    status = subprocess.run(['cargo', 'mutants', *args], check=False).returncode
    # 2 is a mutant that survived and 3 one that timed out; anything else is not a result
    if is_listing(args) or status not in (0, 2, 3):
        return status
    if result_stamp(out) in (None, before):
        print('no mutants were run')
        return status
    return mutants_equivalent.judge_run(out)


class UsageError(Exception):
    """A setting that cannot be used."""


def split_mode(args: list[str]) -> tuple[bool, list[str]]:
    """Take `--diff` off the front of the arguments.

    Returns:
        Whether it was there, and the rest of the arguments, which are cargo-mutants'.
    """
    if args and args[0] == '--diff':
        return True, args[1:]
    return False, args


def comments_mode(setting: str | None, diff_mode: bool) -> str:
    """What to do with the mutants that a comment names, `skip` or `check`.

    Args:
        setting: the value of `MUTANTS_COMMENTS`, if it is set.
        diff_mode: whether only the lines of a diff are mutated.
    """
    if not setting:
        return 'skip' if diff_mode else 'check'
    if setting not in ('skip', 'check'):
        raise UsageError(f'MUTANTS_COMMENTS is `{setting}`, it has to be `skip` or `check`')
    return setting


def arguments(jobs: str, diff: Path | None, args: list[str]) -> list[str]:
    """The arguments of cargo-mutants, which reads the rest of its settings from `.cargo/mutants.toml`.

    Args:
        jobs: the number of mutants tested at once, which `--in-place` does not allow.
        diff: a diff to keep the mutants to the lines of, if any.
        args: the arguments given to this script.
    """
    in_place = '--in-place' in own_arguments(args)
    return [*([] if in_place else ['-j', jobs]), *(['--in-diff', str(diff)] if diff else []), *args]


def diff_revisions(commits: str | None, base: str | None) -> str:
    """The revisions to give `git diff` for the changes that `--diff` mutates.

    Args:
        commits: the value of `MUTANTS_COMMITS`, a commit or a range, if it is set.
        base: the value of `MUTANTS_BASE`, if it is set. It is used without `commits`, for
            what the branch changes since it left that ref.
    """
    if not commits:
        return f'{base or "origin/main"}...HEAD'
    if commits.startswith('-'):
        raise UsageError(f'MUTANTS_COMMITS is `{commits}`, which is not a revision')
    # `rev^!` is the commit alone, against its parent
    if '..' in commits or commits.endswith('^!'):
        return commits
    return f'{commits}^!'


def write_diff(revisions: str, diff: Path) -> bool:
    """Write what a range of commits changes in `src`.

    Args:
        revisions: the commits, as `git diff` takes them.
        diff: the file to write.

    Returns:
        Whether it changes anything. cargo-mutants makes no `mutants.out` for an empty diff.
    """
    diff.parent.mkdir(parents=True, exist_ok=True)
    result = subprocess.run(['git', 'diff', revisions, '--', SOURCE], capture_output=True, check=False)
    if result.returncode != 0:
        raise UsageError(result.stderr.decode(errors='replace').strip())
    diff.write_bytes(result.stdout)
    return bool(result.stdout.strip())


def is_listing(args: list[str]) -> bool:
    """Whether cargo-mutants is asked to list and not to run, which leaves no result to judge."""
    return any(arg in ('--list', '--list-files') for arg in own_arguments(args))


def output_dir(args: list[str], env: Mapping[str, str]) -> Path:
    """The directory cargo-mutants makes `mutants.out` in."""
    out = env.get('CARGO_MUTANTS_OUTPUT') or '.'
    own = own_arguments(args)
    for previous, arg in zip([''] + own, own):
        if arg.startswith('--output='):
            out = arg.removeprefix('--output=')
        elif previous in ('-o', '--output'):
            out = arg
    return Path(out)


def result_stamp(out: Path) -> int | None:
    """When cargo-mutants last started a result in `out`, the `mutants.out` directory, if it has.

    It writes none when a diff leaves it no mutants, and the result of an earlier run may still
    be there, so a run has a result of its own only if this changes over it.
    """
    try:
        return (out / 'lock.json').stat().st_mtime_ns
    except FileNotFoundError:
        return None


def own_arguments(args: list[str]) -> list[str]:
    """The arguments that are cargo-mutants' own, which those for the test tool follow `--`."""
    return args[: args.index('--')] if '--' in args else args


if __name__ == '__main__':
    sys.exit(main(sys.argv, os.environ))
