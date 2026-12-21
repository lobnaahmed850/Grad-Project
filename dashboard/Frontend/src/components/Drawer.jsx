// Investigation panel that slides in from the right. Esc or the backdrop closes it.
import { useEffect } from 'react'
import { motion } from 'framer-motion'
import Icon from './Icon'

export default function Drawer({ title, subtitle, onClose, narrow = false, children, actions }) {
  useEffect(() => {
    const onKey = (event) => { if (event.key === 'Escape') onClose() }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [onClose])

  return (
    <>
      <motion.div className="drawer-backdrop" onClick={onClose}
        initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} transition={{ duration: 0.2 }} />
      <motion.aside
        className={`drawer ${narrow ? 'narrow' : ''}`}
        role="dialog"
        aria-label={typeof title === 'string' ? title : 'Details'}
        initial={{ x: 60, opacity: 0 }}
        animate={{ x: 0, opacity: 1 }}
        exit={{ x: 60, opacity: 0 }}
        transition={{ duration: 0.25, ease: 'easeOut' }}
      >
        <div className="drawer-head">
          <div>
            <h2>{title}</h2>
            {subtitle && <div className="muted" style={{ marginTop: 4, fontSize: 12 }}>{subtitle}</div>}
          </div>
          <div style={{ display: 'flex', gap: 6 }}>
            {actions}
            <button className="icon-button" onClick={onClose} aria-label="Close"><Icon name="close" /></button>
          </div>
        </div>
        <div className="drawer-body">{children}</div>
      </motion.aside>
    </>
  )
}
