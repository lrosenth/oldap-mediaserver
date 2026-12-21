'use strict';

// The constrained Python probe passes the same read-only upload on stdin.
// Only an explicit success code permits the parent to continue. Never resolve URIs.
const fs = require('node:fs');
const validator = require('gltf-validator');
const bytes = fs.readFileSync(0);
validator.validateBytes(bytes, {format: 'glb', maxIssues: 64, writeTimestamp: false})
    .then(({issues}) => {
        process.exitCode = issues.numErrors === 0 && !issues.truncated ? 42 : 2;
    }, () => { process.exitCode = 2; });
