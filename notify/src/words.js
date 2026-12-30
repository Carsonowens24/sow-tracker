// The word filter for farm chat. Strong swear words and slurs are starred out ("s***"); the message still goes through,
// so nobody misses "the sow is down" because of how it was said.
// Left alone on purpose, because farms use them: coon, tranny, cock, ass, rape (the forage crop), and names like Dick.
const L = { a: 'a@4', c: 'c*', e: 'e3', f: 'f', g: 'g9', h: 'h*', i: 'i1!|*', o: 'o0*', s: 's$', u: 'uv*' };
const GAP = '[.*_-]{0,2}';                                               // f.u.c.k
const spell = (w) => [...w].map((c) => '[' + (L[c] || c) + ']{1,8}').join(GAP);     // up to 8 of a letter: gibberish cannot keep the service busy
const any = (list) => '(?:' + list.join('|') + ')';
const WORDS = [
  '\\p{L}{0,12}' + spell('fuck') + '\\p{L}{0,12}',
  '(?:bull|horse|hog|pig|chicken|dip|bat|ape)?' + spell('shit') + any(['s', 'e[rd]s?', 'ing', 'y', 'ier', 'iest', 'holes?', 'heads?', 'shows?', 'loads?', 'bags?', 'storms?', 'faced?']) + '?',
  spell('bitch') + any(['es', 'ed', 'ing', 'y']) + '?',
  spell('cunt') + 's?', spell('twat') + 's?', spell('slut') + any(['s', 'ty']) + '?', spell('whore') + 's?',
  any(['dick', 'ass', 'butt', 'arse']) + '(?:heads?|holes?)', 'cock' + any(['suckers?', 'sucking']),
  spell('nigg') + '(?:[e3]{1,8}r{1,8}|[a@4]{1,8}|u{1,8}h)[sz]?', spell('fagg') + '[o0i]{1,8}t{1,8}s?', 'fags?', 'kikes?', 'gooks?', 'wetbacks?', 'chinks?', 'beaners?',
  'spics?(?! and span)', 'retard(?:s|ed)?', 'kill (?:your|ur) ?self', 'kys'
];
const BAD = new RegExp('(?<![\\p{L}\\p{N}])(?:' + WORDS.join('|') + ')(?![\\p{L}\\p{N}])', 'giu');
export function starWords(text) {
  return text.replace(BAD, (w) => w[0] + w.slice(1).replace(/[^\s]/gu, '*'));
}
