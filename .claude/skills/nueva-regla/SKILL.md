---
name: nueva-regla
description: Añadir una regla nueva a supasafe o cambiar lo que detecta una existente (falso positivo, severidad, nuevo caso). Úsala para cualquier cambio en src/rules/.
---

# Añadir o cambiar una regla

Antes de empezar, lee `CLAUDE.md` (principios, arquitectura y convenciones de severidad) y
`docs/decisions.md`. Si el cambio contradice una decisión de ahí, para y pregunta.

## 0. ¿Hace falta plan?

- **Arreglo pequeño** (un falso positivo, un caso nuevo de una regla que ya existe, un texto): ve
  directo al paso 1.
- **Regla nueva o cambio de severidad por defecto**: es una decisión de producto. Antes de escribir
  código, propón en el hilo qué detectará, qué no, la severidad máxima y los casos que bajan de
  severidad (tests, docs, `.env` local, localhost), y espera el visto bueno de Juan.

## 1. Test primero

- Fichero: `test/rules/<id-en-minúsculas>.test.ts` (p. ej. `test/rules/supa-002.test.ts`).
- Helpers en `test/helpers/`:
  - `source.ts` → `runRule(rule, { 'ruta/fichero.ts': '...' })` para ficheros en memoria.
  - `tmp-project.ts` → proyecto temporal en disco, cuando importan `.gitignore`, `.env` o git.
  - `realistic.ts` → `realisticValue(n)` para un valor que parece real sin escribir uno en el repo.
- Escribe el caso real que motiva el cambio y comprueba que **falla** antes de tocar la regla.
- Siempre positivos **y** negativos. Para un falso positivo, el test negativo es el caso que fallaba,
  y añade un positivo cercano que demuestre que la regla sigue detectando lo de verdad.
- Claves de prueba claramente falsas (`sk-ant-FAKE-TEST-0000…`) o generadas con `realisticValue`.
  Nunca una clave que parezca real escrita en el repo.
- Comprueba también la severidad de cada hallazgo, no solo que exista.

## 2. Implementación

- Una regla por fichero: `src/rules/<categoria>/<id>-<nombre>.ts` (p. ej.
  `src/rules/secrets/secret-004-private-keys.ts`). Mira una regla existente como modelo.
- La interfaz `Rule` de `src/types.ts` manda. `severity` de la regla es la máxima; cada
  `Finding.severity` puede ser menor, nunca mayor.
- Reutiliza `src/rules/shared/` antes de escribir heurísticas nuevas: `test-or-doc.ts`,
  `client-files.ts`, `env-files.ts`, `local-hosts.ts`, `prompt.ts`.
- `evidence` siempre enmascarada con `src/mask.ts`.
- Regla nueva: regístrala en `src/rules/index.ts`.

## 3. Textos (en y es)

- `text.en` y `text.es`: `title`, `explain`, `fix(findings)` y `fixPrompt(findings)`.
- Lenguaje sencillo, sin jerga: el lector no sabe qué es RLS. Si usas un término técnico, explícalo
  en la misma frase.
- `fixPrompt`: un único prompt listo para pegar en Claude/Lovable que cubra todas las ubicaciones.
  **Nunca** un secreto sin enmascarar dentro. Si la clave ya está expuesta, el prompt pide rotarla.
- Si no se puede verificar algo, dilo ("probablemente") o usa un `CoverageNote`.

## 4. Comprobaciones

```bash
npm test && npm run typecheck && npm run lint
```

Si lint falla solo por formato, `npm run format` y vuelve a pasar `npm run lint`.

## 5. CHANGELOG y documentación

- Si cambia lo que detecta o su severidad: entrada en `## [Unreleased]` de `CHANGELOG.md`, en inglés,
  formato Keep a Changelog (`### Added` para regla nueva, `### Changed` para severidad, `### Fixed`
  para falsos positivos). Empieza por el id en negrita: `- **SUPA-002** ...`.
- Regla nueva: añádela a "Reglas actuales" de `CLAUDE.md`, a la tabla "What it checks" y a "Rule
  details" del `README.md`. Si estaba en "Ideas sin implementar", quítala de ahí.
- Si se tomó una decisión de producto (severidad, qué no se detecta a propósito): una línea en
  `docs/decisions.md`.

## 6. Medir (si la regla es nueva o el cambio es grande)

Usa la skill `medir-corpus`. Se ejecuta en el PC de Juan; en el PR solo van cifras agregadas.

## 7. PR

- Un commit por paso, en inglés: `feat(rules): SECRET-005 ...`, `fix(rules): SUPA-002 ...`.
- Rellena `.github/pull_request_template.md`. En "Impacto en la detección", di qué detecta ahora que
  antes no y qué deja de detectar.
- Antes de pedir revisión: CI en verde y `/code-review` sobre el diff.

## Errores ya corregidos (añade aquí los nuevos)

- Ignorar los hallazgos en tests y docs escondía claves reales pegadas en un README: se bajan a
  medium, y un valor que parece real mantiene su severidad.
- Un JWT de `service_role` inventado no es una clave: SUPA-001 solo cuenta tokens emitidos por
  Supabase, con proyecto y firma completa.
