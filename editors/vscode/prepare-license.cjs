const { readFileSync, writeFileSync } = require("node:fs");
const { resolve } = require("node:path");

const root = resolve(__dirname, "../..");
const mit = readFileSync(resolve(root, "LICENSE-MIT"), "utf8");
const apache = readFileSync(resolve(root, "LICENSE-APACHE"), "utf8");

const license = [
    "Clean Code V12 is available under either the MIT License or the Apache License, Version 2.0.",
    mit,
    apache,
].join("\n\n");

writeFileSync(resolve(__dirname, "LICENSE"), license);
