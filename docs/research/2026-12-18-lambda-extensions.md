# Research: where Lambda starts external extensions

Date gathered: 2026-12-18
Purpose: ground the `layer-extensions` root in `internal/runtime/model.json`.

Read through a fetch tool (stored copy, full text):

- https://docs.aws.amazon.com/lambda/latest/dg/lambda-extensions.html,
  section "Execution environment":

  > During the `Init` phase, Lambda extracts layers containing extensions into
  > the `/opt` directory in the execution environment. Lambda looks for
  > extensions in the `/opt/extensions/` directory, interprets each file as an
  > executable bootstrap for launching the extension, and starts all
  > extensions in parallel.

  The same page says an external extension "runs as an independent process
  in the execution environment".

- https://docs.aws.amazon.com/lambda/latest/dg/runtimes-extensions-api.html
  repeats that an extension runs as an independent process. It does not
  mention `/opt/extensions`.

Consequence for the model: a file directly in a layer's `extensions/`
directory is started by Lambda for every runtime, so what is linked into it
is loaded. Because it runs as its own process, it neither shadows nor is
shadowed by the function's or other layers' packages. An extension that is
a script launching a binary elsewhere in `/opt` is not covered: the binary
is outside every documented root and stays ambiguous.
