/**
 * Blocking waits: `job_output({ wait: true })` and `wait_agent`, judged by
 * the ceiling they request.
 */

import { KINDS, verdict } from './shared.js';

export {
    waitReason,
};

/**
 * Tools that block the turn with a `timeout_ms` wait instead of a command.
 *
 * `wait_agent` always blocks; `job_output` blocks only when `wait: true`. Both
 * return the moment their condition is met, so a large timeout is a ceiling, not
 * a planned delay — which is why the caller passes a generous limit and why the
 * refusal targets the requested ceiling rather than the time actually spent.
 */
const WAIT_TOOLS = new Set(['wait_agent', 'job_output']);

/** The timeout the host applies to a blocking wait that names none. */
const DEFAULT_WAIT_MS = 30000;

/**
 * The reason a blocking wait is too long, if any.
 *
 * Both tools accept a `timeout_ms` ceiling and return the moment their condition
 * is met, so the requested ceiling is a budget, not a planned delay. Capping it
 * does not forbid waiting: it forces the wait back into a step boundary, where
 * the agent can look at the job and decide again instead of sitting frozen for
 * the whole ceiling. A malformed or absent `timeout_ms` takes the host default,
 * which fails open.
 *
 * This judge sees only the call, so it cannot know that the waited-on job has
 * already settled and the call would return at once; such a call is refused too.
 * That costs one extra tool call and no lost work, because the retry carries a
 * shorter ceiling and returns the output immediately.
 *
 * @param {string} toolName
 * @param {Record<string, unknown>} args
 * @param {number} maxWaitMs - longest blocking wait worth allowing.
 * @returns {{ kind: string, reason: string } | null} a verdict, or null when the
 *   wait is bounded.
 */
function waitReason(toolName, args, maxWaitMs) {
    if (!WAIT_TOOLS.has(toolName)) return null;
    // `job_output` without `wait: true` reads what is already there and returns.
    if (toolName === 'job_output' && args.wait !== true) return null;
    const requested = typeof args.timeout_ms === 'number' && Number.isFinite(args.timeout_ms)
        ? args.timeout_ms
        : DEFAULT_WAIT_MS;
    if (requested <= maxWaitMs) return null;
    return verdict(KINDS.WAIT, `a ${Math.round(requested / 1000)}s blocking wait`);
}
