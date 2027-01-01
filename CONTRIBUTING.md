# Contributing to Picoquic

Contributions are welcome: issues, bug fixes, tests, documentation, and new features.

## You are the author

When you submit a pull request, you are its author, and you take personal responsibility for it.
This is true regardless of the tools that you used to develop it: editor, code generator, static
analyzer, or AI assistant. We do not ask which tools you used, and we do not treat contributions
differently because of them. We do expect that:

* You have read and understood every line that you submit, and you can explain why it is there.
* You have checked that the code works, and that the description of the PR is accurate. If you write that
  a test fails without the fix, you have seen it fail.
* You have the right to submit the code under the [license of the project](LICENSE).
* You answer the review comments yourself. You can use tools to prepare the answer, but we want to discuss
  with a person who understands the change.

Please do not advertise tools in commit messages, PR descriptions, comments or code. This includes
lines such as "Generated with ..." or "Written with ...", and "Co-authored-by" lines that name a tool.
Many tools add these lines by default: please remove them before submitting.
Similarly, the author of each commit must be a person, not a tool. Crediting people is
always welcome. 

The same rules apply to issues. If a tool found a problem, verify it before filing the issue, and explain how to
reproduce it.

## Before writing code

For a small bug fix, just submit a PR. For a new feature or a large change, please open an issue first, so we
can agree on the design before you spend time on it.

To report a vulnerability, see the [security policy](SECURITY.md).

## Preparing a pull request

* Address one issue per PR. Small PRs are reviewed faster.
* Explain the problem, and why the change solves it. Keep the description short.
* If the change affects the protocol, check it against the text of the RFC or of the draft, and cite the section.
* Add a test that fails without the change. If the change rejects bad input, test the rejected cases too.
* Add new tests to the table in `picoquic_t/picoquic_t.c` or `picohttp_t/picohttp_t.c`, and to the Visual Studio
  unit tests in `UnitTest1/unittest1.cpp`.
* Follow the style of the surrounding code. Indent with 4 spaces, not tabs. Keep comments short.
* Avoid Gotos.
* As much as possible avoid returning from the middle of a function as that could bypass cleanup functions and make maintenance harder.
* No single instruction if branches, always use surrounding curly braces.
* Make sure that the code compiles without warnings on Windows, Linux and MacOS. The CI checks that, and all the
  tests must pass before we merge.