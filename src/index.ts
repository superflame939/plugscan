export { scanText, type ScanOptions, type ScanResult } from './analyze.js';
export { scanFile, detectType, expandPaths, MAX_BYTES } from './scan.js';
export { deobfuscate } from './deob/index.js';
export { RULES } from './rules/index.js';
export { toJson } from './report/json.js';
export { toText } from './report/text.js';
export * from './types.js';
