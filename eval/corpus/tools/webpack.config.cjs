// Corpus webpack config; MODE selects production (minified) or development.
const path = require("node:path");
module.exports = {
  mode: process.env.MODE || "production",
  target: "node",
  devtool: false,
  entry: path.resolve(process.env.APP, "src/handler.js"),
  output: { path: process.env.OUTDIR, filename: "index.js", library: { type: "commonjs2" } },
  context: process.env.APP,
  resolve: { modules: [path.resolve(process.env.APP, "node_modules")] },
};
