// The Java verifier of this repository (java/, package net.plenipo.verifier), built with `mvn -B -ntp verify` in java/
// first. One Java process stays up for the whole run and answers one JSON line per vector, so the JVM starts once.
// The vectors are read as their notes say, in java/src/test/java/net/plenipo/verifier/Conformance.java and
// Sequences.java, the same reading as sequences.mjs for the TypeScript library.
import { spawn } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';

const javaDir = fileURLToPath(new URL('../../java/', import.meta.url));
const classes = `${javaDir}target/classes`;
const testClasses = `${javaDir}target/test-classes`;
if (!existsSync(`${testClasses}/net/plenipo/verifier/Conformance.class`)) {
  throw new Error('build the Java package first: mvn -B -ntp verify in java/');
}
const version = /<version>([^<]+)<\/version>/.exec(readFileSync(`${javaDir}pom.xml`, 'utf8').split('</parent>').pop())?.[1] ?? '?';

export const name = `plenipo-java ${version} (this repository)`;

const sep = process.platform === 'win32' ? ';' : ':';
const child = spawn('java', ['-cp', `${classes}${sep}${testClasses}`, 'net.plenipo.verifier.Conformance'], {
  stdio: ['pipe', 'pipe', 'inherit'],
});
const waiting = [];
createInterface({ input: child.stdout }).on('line', (line) => waiting.shift()?.resolve(line));
child.on('exit', (code) => {
  for (const w of waiting.splice(0)) w.reject(new Error(`the Java verifier exited (${code})`));
});

function ask(vector, file) {
  return new Promise((resolve, reject) => {
    waiting.push({
      resolve: (line) => {
        const out = JSON.parse(line);
        if (out && !Array.isArray(out) && out.error) reject(new Error(out.error));
        else resolve(out);
      },
      reject,
    });
    child.stdin.write(`${JSON.stringify({ vector, file })}\n`);
  });
}

export const verify = ask;
export const verifySequence = ask;
