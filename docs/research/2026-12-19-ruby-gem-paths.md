# Research: where the Ruby runtime finds gems

Date gathered: 2026-12-19
Purpose: ground the Ruby roots in `internal/runtime/model.json`, and record
why there is no ordering rule between them.

Read through a fetch tool (the `.md` copies, full text). None of the pages
shows a copy date.

- https://docs.aws.amazon.com/lambda/latest/dg/ruby-layers.md, section
  "Package your layer content":

  > Your layer's .zip file must use one of these directory structures:

  followed by `ruby/gems/{{x.x.x}}` "(where {{x.x.x}} is your Ruby version,
  for example `3.4.0`)" and `ruby/lib`. The same page says "Bundler commands
  such as `bundler/setup` and `Bundler.require` are not supported" and "You
  must require each gem individually in your function code."

- https://docs.aws.amazon.com/lambda/latest/dg/packaging-layers.md, section
  "Layer paths for each Lambda runtime", Ruby list: `ruby/gems/3.4.0`
  (`GEM_PATH`) and `ruby/lib` (`RUBYLIB`).

- https://docs.aws.amazon.com/lambda/latest/dg/ruby-package.md:

  > This command sets `vendor/bundle` as the default path for gem
  > installations.

  The example zip output shows `vendor/bundle/ruby/3.2.0/`. The page also
  says "Dependencies in your .zip file or in Lambda layers take precedence
  over versions included in the runtime", which concerns the runtime's own
  gems only.

- https://docs.aws.amazon.com/lambda/latest/dg/configuration-envvars.md,
  unreserved variables: "`GEM_PATH` – ([Ruby](lambda-ruby.md)) The Ruby
  library path", with the value
  `$LAMBDA_TASK_ROOT/vendor/bundle/ruby/3.3.0:/opt/ruby/gems/3.3.0`. The page
  says "The sample values shown reflect the latest runtimes" and that values
  "can vary on earlier runtimes".

Not found: any statement of precedence between the function's gems and the
layers', or among `GEM_PATH` entries, beyond the sample value. No page maps
runtime identifiers to gem directory names. The examples pair `ruby3.2` with
`3.2.0`, `ruby3.3` with `3.3.0` and `ruby3.4` with `3.4.0`. That is RubyGems'
own convention: a gem directory is named for the Ruby API version, `X.Y.0`.

Consequence for the model:

- The roots are the function's `vendor/bundle/ruby/X.Y.0` and a layer's
  `ruby/gems/X.Y.0`. A gem is placed by the gemspec RubyGems writes into
  the root's `specifications/` directory on install.
- `ruby/lib` is on `RUBYLIB` and holds plain Ruby files, not installed gems,
  so no package is placed there.
- There is no ordering rule. `GEM_PATH` order is documented only as a
  sample. Even with it, order decides nothing between two versions:
  RubyGems activates the newest installed version that satisfies the
  requirement, from whichever `GEM_PATH` directory holds it, unless Bundler
  or an explicit `gem` call pins one. Two copies of a gem are therefore
  ambiguous, as Java's layer copies are.
