// Corpus rollup config; MINIFY=1 adds terser.
import commonjs from "@rollup/plugin-commonjs";
import json from "@rollup/plugin-json";
import resolve from "@rollup/plugin-node-resolve";
import terser from "@rollup/plugin-terser";
import path from "node:path";
export default {
  input: path.resolve(process.env.APP, process.env.ENTRY || "src/handler.js"),
  output: {
    file: path.join(process.env.OUTDIR, process.env.FORMAT === "es" ? "index.mjs" : "index.js"),
    format: process.env.FORMAT || "cjs",
    inlineDynamicImports: true,
  },
  plugins: [resolve({ preferBuiltins: true, rootDir: process.env.APP }), commonjs(), json(),
    ...(process.env.MINIFY ? [terser()] : [])],
  onwarn: () => {},
};
