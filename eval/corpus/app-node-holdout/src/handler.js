// Held-out corpus handler.
const middy = require("@middy/core");
const Ajv = require("ajv");
const { XMLParser } = require("fast-xml-parser");
const { Hono } = require("hono");
const jose = require("jose");
const yup = require("yup");

const ajv = new Ajv();
const validate = ajv.compile({ type: "object", properties: { xml: { type: "string" } } });
const schema = yup.object({ xml: yup.string().required() });
const app = new Hono();
app.get("/", (c) => c.text("ok"));

const base = async (event) => {
  validate(event);
  await schema.validate(event);
  const doc = new XMLParser().parse(event.xml || "<a/>");
  const key = await jose.generateSecret("HS256");
  return { doc, key: typeof key, routes: typeof app.fetch };
};
exports.handler = middy(base);
