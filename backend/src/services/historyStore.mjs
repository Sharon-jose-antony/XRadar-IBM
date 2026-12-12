import { SERVER_CONFIG } from '../config/constants.mjs';

/**
 * Creates a bounded in-memory scan history store for the active backend process.
 */
export function createHistoryStore(limit = SERVER_CONFIG.historyLimit) {
  const entries = [];

  return {
    record(result) {
      entries.unshift({
        analyzedAt: result.analyzedAt,
        target: result.summarySignals.urlAnalyzed || result.summarySignals.registrableDomain || 'Text Message',
        matchedBrand: result.summarySignals.matchedBrand,
        score: result.score,
        level: result.verdict.level,
      });
      if (entries.length > limit) {
        entries.length = limit;
      }
    },
    list() {
      return [...entries];
    },
  };
}
