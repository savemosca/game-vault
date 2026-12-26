import { useState, type FormEvent } from 'react';
import { useTranslation } from 'react-i18next';
import { gameClient } from '../../api/client';
import SystemPicker from '../../components/SystemPicker';
import { Alert, Modal } from '../../components/ui';
import { CopyKind, KINDS, emptyDetails, kindKey, STORE_PLATFORMS } from '../../lib/model';
import { useAppData } from '../../state/AppData';
import { useAction } from '../../lib/useAction';
import type { TitleMatch } from '../../gen/gamevault/v1/lookup_pb';
import { platformFor, sameTitleGame } from '../../lib/titleSearch';
import TitleSearch from './TitleSearch';

/** Registers a new game together with its first copy. More copies are added from the game detail. */
export default function NewGameDialog({ onClose, onCreated }: { onClose: () => void; onCreated: (id: string) => void }) {
  const { t } = useTranslation();
  const { putGame, games } = useAppData();
  const [title, setTitle] = useState('');
  const [kind, setKind] = useState<CopyKind>(CopyKind.PHYSICAL);
  const [platform, setPlatform] = useState('');
  const [picked, setPicked] = useState<TitleMatch | null>(null);
  const owned = sameTitleGame(games, title);
  const physical = kind === CopyKind.PHYSICAL;
  // The dialog closes on success, so it stays busy until it goes.
  const { busy, error, run } = useAction({ keepBusyOnSuccess: true });

  const pick = (m: TitleMatch) => {
    setTitle(m.title);
    setPicked(m);
    setPlatform(platformFor(m, physical, platform));
  };

  const submit = (e: FormEvent) => {
    e.preventDefault();
    run(async () => {
      const res = await gameClient.createGame({ title, links: picked?.links ?? {}, copies: [{ ...emptyDetails(kind), platform }] });
      putGame(res.game!);
      onCreated(res.game!.id);
    });
  };

  return (
    <Modal title={t('library.addGame')} onClose={onClose}
      footer={<>
        <span className="spacer" />
        <button type="button" onClick={onClose}>{t('common.cancel')}</button>
        <button type="submit" form="new-game" className="primary" disabled={busy || !title.trim()}>{t('common.create')}</button>
      </>}>
      <form id="new-game" onSubmit={submit}>
        <div className="grid">
          <TitleSearch value={title} picked={picked} onPick={pick} onChange={(v) => { setTitle(v); setPicked(null); }} />
          {owned && (
            <p className="span2 title-owned">
              {t('newGame.owned', { title: owned.title })}{' '}
              <button type="button" className="link" onClick={() => onCreated(owned.id)}>{t('newGame.openOwned')}</button>
            </p>
          )}
          <label>
            {t('newGame.firstCopy')}
            <select value={kind} onChange={(e) => setKind(Number(e.target.value))}>
              {KINDS.map((k) => <option key={k} value={k}>{t(`kind.${kindKey(k)}`)}</option>)}
            </select>
          </label>
          {physical ? (
            <SystemPicker label={t('copy.platform')} value={platform} onChange={setPlatform} />
          ) : (
            <label>
              {t('copy.platform')}
              <input list="new-platforms" value={platform} onChange={(e) => setPlatform(e.target.value)} />
              <datalist id="new-platforms">{STORE_PLATFORMS.map((p) => <option key={p} value={p} />)}</datalist>
            </label>
          )}
          {physical && picked && picked.systems.length > 1 && (
            <div className="span2 title-systems" role="group" aria-label={t('newGame.systems')}>
              <span className="muted small">{t('newGame.systems')}</span>
              {picked.systems.map((s) => (
                <button key={s} type="button" className="small-button" aria-pressed={s === platform} onClick={() => setPlatform(s)}>{s}</button>
              ))}
            </div>
          )}
        </div>
        <p className="muted small">{t('newGame.hint')}</p>
        {error && <Alert tone="error">{error}</Alert>}
      </form>
    </Modal>
  );
}
