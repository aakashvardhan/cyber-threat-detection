import { useEffect, useRef } from 'react';

/** A dialog over the page: closes with Esc, the × button or a click outside. Focus moves into it once, when it
    opens (to the first field, else the first button), and back where it was when it closes. The page behind keeps
    re-rendering (live feed, polling), so nothing here may run again on a re-render: that would steal the focus. */
export default function Modal({ title, onClose, children, footer, wide = false, label }) {
  const box = useRef(null);
  const close = useRef(onClose);
  close.current = onClose;
  useEffect(() => {
    const before = document.activeElement;
    const el = box.current;
    if (el && !el.contains(document.activeElement)) {
      (el.querySelector('.modal-body input, .modal-body select, .modal-body textarea')
        ?? el.querySelector('.modal-body button, .modal-foot button, [href]')
        ?? el.querySelector('button'))?.focus();
    }
    const onKey = (e) => { if (e.key === 'Escape') close.current?.(); };
    document.addEventListener('keydown', onKey);
    return () => { document.removeEventListener('keydown', onKey); before?.focus?.(); };
  }, []);
  return (
    <div className="modal-back" onMouseDown={(e) => { if (e.target === e.currentTarget) close.current?.(); }}>
      <div ref={box} className={`modal${wide ? ' modal-wide' : ''}`} role="dialog" aria-modal="true" aria-label={label ?? title}>
        <div className="modal-head">
          <h2>{title}</h2>
          <button className="btn btn-sm btn-ghost" onClick={() => close.current?.()} aria-label="Close">×</button>
        </div>
        <div className="modal-body">{children}</div>
        {footer && <div className="modal-foot">{footer}</div>}
      </div>
    </div>
  );
}
