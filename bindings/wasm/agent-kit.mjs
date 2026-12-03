// SPDX-License-Identifier: Apache-2.0
import { copyFile, lstat, mkdir, readFile, readdir, writeFile } from 'node:fs/promises';
import { constants } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const skillName = 'pqabe-sdk-usage';

async function safeDirectory(path) {
  try { await mkdir(path); } catch (error) { if (error.code !== 'EEXIST') throw error; }
  const info = await lstat(path);
  if (info.isSymbolicLink() || !info.isDirectory()) throw new Error(`Refusing linked or non-directory export path: ${path}`);
}

async function resources(directory, prefix = '') {
  const files = [];
  for (const entry of await readdir(directory, { withFileTypes: true })) {
    const path = join(directory, entry.name);
    if (entry.isSymbolicLink()) throw new Error(`Refusing linked SDK resource: ${path}`);
    const relative = join(prefix, entry.name);
    if (entry.isDirectory()) files.push(...await resources(path, relative));
    else if (entry.isFile()) files.push(relative);
  }
  return files.sort();
}

export async function exportAgentKit(source, project) {
  let manifest;
  try {
    manifest = JSON.parse(await readFile(join(source, 'manifest.json'), 'utf8'));
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
    // Repository use before packaging; installed bundles always carry a manifest.
    const version = (await readFile(resolve(source, '..', process.env.VERSION_FILE || 'VERSION'), 'utf8')).trim();
    manifest = { schema_version: 1, sdk_version: version, skills: [skillName] };
  }
  if (manifest.schema_version !== 1 || manifest.skills?.length !== 1 || manifest.skills[0] !== skillName || !manifest.sdk_version) {
    throw new Error('Invalid SDK agent kit manifest');
  }
  const skill = join(source, 'skills', skillName);
  const files = await resources(skill);
  if (!files.includes('SKILL.md')) throw new Error('Missing SDK skill resources');
  project = resolve(project);
  await mkdir(project, { recursive: true });
  await safeDirectory(join(project, '.agents'));
  await safeDirectory(join(project, '.agents', 'skills'));
  const target = join(project, '.agents', 'skills', skillName);
  await mkdir(target); // No recursive flag: refuse any existing skill.
  for (const file of files) {
    await mkdir(dirname(join(target, file)), { recursive: true });
    await copyFile(join(skill, file), join(target, file), constants.COPYFILE_EXCL);
  }
  await writeFile(join(target, 'manifest.json'), `${JSON.stringify(manifest, null, 2)}\n`, { flag: 'wx' });
  return target;
}

export async function agentKitMain(args) {
  if (args.length === 0 || (args.length === 1 && ['--help', '-h', 'help'].includes(args[0]))
      || (args.length === 2 && args[0] === 'export' && ['--help', '-h'].includes(args[1]))) {
    console.log('Usage: pq-cp-abe agent-kit export <project>\nCreates a project-local SDK skill; existing skills are never overwritten.');
    return;
  }
  if (args.length !== 2 || args[0] !== 'export') throw new Error('Usage: pq-cp-abe agent-kit export <project>');
  const root = resolve(dirname(fileURLToPath(import.meta.url)), '../..');
  const target = await exportAgentKit(join(root, 'agent-kit'), args[1]);
  console.log(`Exported SDK skill to ${target}`);
}
