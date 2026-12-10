import type { Lang } from '../types.js';
import { en, type Messages } from './en.js';

const MESSAGES: Record<Lang, Messages> = { en };

export function messages(lang: Lang): Messages {
  return MESSAGES[lang];
}

export type { Messages };
