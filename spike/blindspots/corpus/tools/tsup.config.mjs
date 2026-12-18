// Corpus tsup config: bundle every dependency, as a Lambda deploy would.
export default {
  entry: [process.env.ENTRY],
  outDir: process.env.OUTDIR,
  platform: "node",
  target: "node22",
  noExternal: [/.*/],
  silent: true,
};
