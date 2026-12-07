import { catalog, runChecks } from './index.mjs';

const json = process.argv.includes('--json');
const titles = new Map(catalog.checks.map(({ id, title }) => [id, title]));

const result = await runChecks((event) => {
  if (json) {
    console.log(JSON.stringify(event));
  } else if (event.type === 'trace') {
    console.log(`  ${event.message}`);
  } else if (event.type === 'check_finished') {
    console.log(`${event.status.toUpperCase()} ${titles.get(event.id)} (${event.durationMs.toFixed(1)} ms)`);
    console.log(`  ${event.details}`);
  }
});

if (!json) {
  console.log(`\n${result.passed}/${result.total} passed. These are local conformance and model checks.`);
}
process.exitCode = result.failed ? 1 : 0;
