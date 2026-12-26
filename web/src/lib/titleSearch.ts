import type { TitleMatch } from '../gen/gamevault/v1/lookup_pb';

/** The shortest text worth searching: fewer characters match half of any catalog. */
export const MIN_TITLE_QUERY = 3;

/** The comparison form of a title: lower case, without accents or punctuation. */
export function titleKey(title: string): string {
  return title.normalize('NFKD').replace(/\p{M}/gu, '').toLowerCase().replace(/[^\p{L}\p{N}]+/gu, ' ').trim();
}

/** The game of the library with that title, if there is one. */
export function sameTitleGame<T extends { title: string }>(games: T[], title: string): T | undefined {
  const key = titleKey(title);
  return key ? games.find((g) => titleKey(g.title) === key) : undefined;
}

/** The platform to fill in for a chosen game: its only system for a disc, Steam for a digital copy of a
 *  game found there. What the user already filled in stays. */
export function platformFor(match: Pick<TitleMatch, 'systems' | 'links'>, physical: boolean, current: string): string {
  if (current) return current;
  if (physical) return match.systems.length === 1 ? match.systems[0]! : '';
  return match.links.steam ? 'Steam' : '';
}
