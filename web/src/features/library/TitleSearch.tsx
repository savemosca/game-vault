import { useEffect, useId, useState, type KeyboardEvent } from 'react';
import { useTranslation } from 'react-i18next';
import { lookupClient, proxiedImage } from '../../api/client';
import type { TitleMatch } from '../../gen/gamevault/v1/lookup_pb';
import { MIN_TITLE_QUERY } from '../../lib/titleSearch';

/** The title field of a new game: games are proposed while the user types, and any text is allowed.
 *  The list sits in the page's flow, so the dialog scrolls it instead of clipping it. */
export default function TitleSearch({ value, picked, onChange, onPick }: {
  value: string;
  /** The chosen game, until the title is changed by hand. */
  picked: TitleMatch | null;
  onChange: (title: string) => void;
  onPick: (match: TitleMatch) => void;
}) {
  const { t } = useTranslation();
  const listId = useId();
  const [matches, setMatches] = useState<TitleMatch[]>([]);
  const [searched, setSearched] = useState('');
  const [active, setActive] = useState(-1);
  const [closed, setClosed] = useState(false);

  const query = value.trim();
  const wanted = !picked && !closed && query.length >= MIN_TITLE_QUERY;

  useEffect(() => {
    if (!wanted) return;
    const abort = new AbortController();
    const timer = setTimeout(() => {
      lookupClient.searchTitles({ query }, { signal: abort.signal }).then(
        (res) => res.matches,
        () => [], // the title can always be typed whole
      ).then((found) => {
        if (abort.signal.aborted) return;
        setMatches(found);
        setSearched(query);
        setActive(-1);
      });
    }, 350); // debounce typing
    return () => {
      clearTimeout(timer);
      abort.abort();
    };
  }, [query, wanted]);

  // While the next answer is on its way the previous list stays, so it does not flicker.
  const open = wanted && matches.length > 0;
  const searching = wanted && searched !== query;

  const pick = (m: TitleMatch) => {
    setMatches([]);
    setSearched('');
    onPick(m);
  };

  const onKeyDown = (e: KeyboardEvent) => {
    if (!open) return;
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      e.preventDefault();
      const n = matches.length;
      setActive((i) => (e.key === 'ArrowDown' ? (i + 1) % n : (i <= 0 ? n : i) - 1));
    } else if (e.key === 'Enter' && matches[active]) {
      e.preventDefault(); // choose, do not send the form
      pick(matches[active]);
    } else if (e.key === 'Escape') {
      e.preventDefault();
      e.stopPropagation(); // close the list, not the dialog
      setClosed(true);
    }
  };

  return (
    <div className="span2 title-search">
      <label>
        {t('game.title')}
        <input autoFocus required value={value} autoComplete="off" role="combobox" aria-autocomplete="list" aria-expanded={open}
          aria-controls={listId} aria-activedescendant={open && active >= 0 ? `${listId}-${active}` : undefined}
          onChange={(e) => { setClosed(false); onChange(e.target.value); }} onKeyDown={onKeyDown} />
      </label>
      <p className="muted small title-search-state" role="status">
        {searching ? t('newGame.searching')
          : wanted && !matches.length ? t('newGame.noMatches')
            : open ? t('newGame.pick') : !picked && t('newGame.type')}
      </p>
      <ul id={listId} role="listbox" aria-label={t('newGame.pick')} className="title-options" hidden={!open}>
        {matches.map((m, i) => (
          <li key={`${m.providerId}:${m.title}:${m.year}:${i}`} id={`${listId}-${i}`} role="option" aria-selected={i === active}
            ref={i === active ? (el) => el?.scrollIntoView({ block: 'nearest' }) : undefined}
            className={i === active ? 'title-option active' : 'title-option'}
            onMouseDown={(e) => e.preventDefault()} onClick={() => pick(m)}>
            <TitleLine match={m} art={matches.some((x) => x.thumbUrl !== '')} />
          </li>
        ))}
      </ul>
    </div>
  );
}

/** A proposed game: its title, year and systems, and its image when any in the list has one. */
function TitleLine({ match, art }: { match: TitleMatch; art: boolean }) {
  const more = [match.year ? String(match.year) : '', match.systems.join(', ')].filter(Boolean).join(' · ');
  return (
    <>
      {art && <span className="title-option-art">{match.thumbUrl && <img src={proxiedImage(match.thumbUrl)} alt="" loading="lazy" />}</span>}
      <span className="title-option-text">
        <span>{match.title}</span>
        {more && <span className="muted small">{more}</span>}
      </span>
    </>
  );
}
