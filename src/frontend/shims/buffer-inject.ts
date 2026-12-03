/**
 * Buffer global for the browser bundle. esbuild injects this file into
 * any module that references the free variable Buffer, so the engine
 * code (which uses Buffer.from / .toString('hex')) runs unchanged in
 * the browser. Platform primitive only, no passport logic.
 */
import { Buffer } from 'buffer';

export { Buffer };
