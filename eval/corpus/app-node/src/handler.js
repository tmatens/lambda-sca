// Spike A corpus handler. Touches each dependency so bundlers keep it.
const axios = require("axios");
const dayjs = require("dayjs");
const jwt = require("jsonwebtoken");
const _ = require("lodash");
const semver = require("semver");
const { v4: uuidv4 } = require("uuid");
const { z } = require("zod");
const { describe } = require("./util");

const Event = z.object({ name: z.string(), version: z.string() });

exports.handler = async (event) => {
  const e = Event.parse(event);
  const token = jwt.sign({ sub: e.name }, "not-a-secret-corpus-fixture");
  return {
    id: uuidv4(),
    at: dayjs(0).toISOString(),
    valid: semver.valid(e.version) !== null,
    keys: _.sortBy(Object.keys(event)),
    token: token.length,
    client: typeof axios.create,
    text: describe(e.name),
  };
};
