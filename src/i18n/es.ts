import type { Messages } from './en.js';

export const es: Messages = {
  scanned: (files, path) => `${files} ficheros analizados en ${path}`,
  skipped: (n) => `${n} omitidos (binarios o de más de 1 MB)`,
  score: 'Puntuación',
  severity: { critical: 'crítico', high: 'alto', medium: 'medio', low: 'bajo' },
  severityCount: (n, s) => {
    const word = { critical: 'crítico', high: 'alto', medium: 'medio', low: 'bajo' }[s];
    return `${n} ${n === 1 ? word : `${word}s`}`;
  },
  notVerified: 'Sin verificar',
  checkIt: 'Compruébalo tú (copia y ejecuta esto, no cambia nada):',
  noFindings: 'Las comprobaciones que se han ejecutado no han encontrado problemas.',
  whatsWrong: 'Qué pasa',
  howToFix: 'Cómo arreglarlo',
  fixPrompt: 'Prompt para arreglarlo (pégalo en Claude, Lovable, Cursor…)',
  locations: (n) => (n === 1 ? '1 sitio' : `${n} sitios`),
  footerBlocking:
    'Arregla primero los problemas críticos y altos. Tu código no ha salido de este ordenador.',
  footerOk: 'Tu código no ha salido de este ordenador.',
};
