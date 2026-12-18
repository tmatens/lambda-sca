// Spike A corpus handler with ESM-only dependencies.
import { format, addDays } from "date-fns";
import { sortBy, chunk, debounce, merge } from "lodash-es";
import { nanoid } from "nanoid";
import { v4 as uuidv4 } from "uuid";

export const handler = async (event) => ({
  id: nanoid(),
  rid: uuidv4(),
  day: format(addDays(new Date(0), 1), "yyyy-MM-dd"),
  keys: sortBy(Object.keys(event)),
  parts: chunk([1, 2, 3, 4], 2),
  merged: merge({}, event),
  later: typeof debounce,
});
