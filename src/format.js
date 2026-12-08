/**
 * Wording shared by the rule groups: how a duration is written for a model.
 */

export {
    formatSeconds,
};

/**
 * A delay in the wording a model reads, from a value in seconds.
 *
 * `3600s` is harder to read than `1h`, and a millisecond-derived figure printed
 * to three decimals (`20.001s`) is noise. Whole units are used when the value is
 * one; anything else keeps seconds with at most one decimal.
 *
 * @param {number} seconds
 * @returns {string}
 */
function formatSeconds(seconds) {
    for (const [unit, size] of [['d', 86400], ['h', 3600], ['m', 60]]) {
        if (seconds >= size && seconds % size === 0) return `${seconds / size}${unit}`;
    }
    return `${Math.round(seconds * 10) / 10}s`;
}
