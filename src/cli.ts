#!/usr/bin/env node
import { main } from './cli-main.js';
import { ignoreClosedPipe } from './stdio.js';

ignoreClosedPipe(process.stdout, process.stderr);
process.exitCode = main(process.argv.slice(2));
