import { DEMO_PRESETS } from '../services/analyzer/presets.mjs';
import { runThreatAnalysis } from '../services/analyzer/riskScorer.mjs';
import { PayloadTooLargeError, readJsonBody, sendJson } from '../utils/http.mjs';

/**
 * Builds route controller handlers for the threat-analysis API.
 */
export function createAnalyzeController({ historyStore }) {
  return {
    getHealth(_req, res) {
      sendJson(res, 200, { status: 'ok', service: 'x-radar-consumer' });
    },

    getPresets(_req, res) {
      sendJson(res, 200, { presets: DEMO_PRESETS });
    },

    getHistory(_req, res) {
      sendJson(res, 200, { history: historyStore.list() });
    },

    async postAnalyze(req, res) {
      try {
        const body = await readJsonBody(req);
        const result = await runThreatAnalysis({
          url: typeof body.url === 'string' ? body.url : '',
          message: typeof body.message === 'string' ? body.message : '',
          liveLookup: body.liveLookup !== false,
        });

        historyStore.record(result);
        sendJson(res, 200, result);
      } catch (err) {
        if (err instanceof PayloadTooLargeError) {
          sendJson(res, 413, { error: err.message });
          return;
        }
        const status = err instanceof SyntaxError || err.message.includes('Provide') ? 400 : 500;
        sendJson(res, status, { error: err.message });
      }
    },
  };
}
