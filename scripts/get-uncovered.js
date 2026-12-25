import fs from 'node:fs';
import path from 'node:path';
import libCoverage from 'istanbul-lib-coverage';

// Parse CLI arguments
const typeArg = process.argv.find((arg) => arg.startsWith('--type='));
const metric = typeArg ? typeArg.split('=')[1] : 'line';

const outArg = process.argv.find((arg) => arg.startsWith('--out='));
const customOutPath = outArg ? outArg.split('=')[1] : null;

const defaultOutputFiles = {
  line: './coverage/uncovered-lines.json',
  branch: './coverage/uncovered-branches.json',
  statement: './coverage/uncovered-statements.json',
  function: './coverage/uncovered-functions.json',
  all: './coverage/uncovered-all.json',
};

if (!defaultOutputFiles[metric]) {
  console.error(`Invalid --type="${metric}". Use one of: ${Object.keys(defaultOutputFiles).join(', ')}`);
  process.exit(1);
}

function getMissingLines(fileCoverage, type) {
  const { data } = fileCoverage;
  const lines = new Set();

  if (type === 'line') {
    fileCoverage.getUncoveredLines().forEach((line) => lines.add(Number(line)));
  } else if (type === 'statement') {
    for (const [id, count] of Object.entries(data.s)) {
      if (count === 0) {
        lines.add(data.statementMap[id].start.line);
      }
    }
  } else if (type === 'branch') {
    for (const [id, counts] of Object.entries(data.b)) {
      const branch = data.branchMap[id];
      counts.forEach((count, index) => {
        if (count === 0) {
          const loc = branch.locations?.[index] || branch.loc;
          if (loc?.start?.line) lines.add(loc.start.line);
        }
      });
    }
  } else if (type === 'function') {
    for (const [id, count] of Object.entries(data.f)) {
      if (count === 0) {
        const fn = data.fnMap[id];
        const line = fn.decl?.start?.line ?? fn.loc?.start?.line;
        if (line) lines.add(line);
      }
    }
  }

  return [...lines].sort((a, b) => a - b);
}

const rawCoverage = JSON.parse(fs.readFileSync('./coverage/coverage-final.json', 'utf8'));
const coverageMap = libCoverage.createCoverageMap(rawCoverage);

const uncoveredReport = {};

for (const filePath of coverageMap.files()) {
  const fileCoverage = coverageMap.fileCoverageFor(filePath);

  if (metric === 'all') {
    const result = {
      line: getMissingLines(fileCoverage, 'line'),
      branch: getMissingLines(fileCoverage, 'branch'),
      statement: getMissingLines(fileCoverage, 'statement'),
      function: getMissingLines(fileCoverage, 'function'),
    };

    const hasUncovered = Object.values(result).some((arr) => arr.length > 0);
    if (hasUncovered) {
      uncoveredReport[filePath] = result;
    }
  } else {
    const missing = getMissingLines(fileCoverage, metric);
    if (missing.length > 0) {
      uncoveredReport[filePath] = missing;
    }
  }
}

// Keep top-level object formatted while keeping each line array on a single line
const prettyJson = JSON.stringify(uncoveredReport, null, 2).replace(
  /\[\s+([\s\S]*?)\s+\]/g,
  (_, items) => `[${items.replace(/\s+/g, ' ')}]`
);

const outputPath = customOutPath || defaultOutputFiles[metric];
fs.mkdirSync(path.dirname(outputPath), { recursive: true });
fs.writeFileSync(outputPath, `${prettyJson}\n`, 'utf8');

console.log(`Wrote ${metric} coverage report to ${outputPath}`);