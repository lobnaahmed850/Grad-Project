// Animates a number from its previous value to the new one (600 ms, ease-out).
// With reduced motion on, the number changes at once.
import { useEffect, useRef, useState } from 'react'
import { animate, useReducedMotion } from 'framer-motion'

export function useCountUp(target) {
  const reduce = useReducedMotion()
  const [shown, setShown] = useState(reduce ? target : 0)
  const previous = useRef(0)

  useEffect(() => {
    if (target == null || Number.isNaN(target)) return undefined
    const from = previous.current
    previous.current = target
    if (reduce) {
      const frame = requestAnimationFrame(() => setShown(target))
      return () => cancelAnimationFrame(frame)
    }
    const controls = animate(from, target, { duration: 0.6, ease: 'easeOut', onUpdate: setShown })
    return () => controls.stop()
  }, [target, reduce])

  return shown
}
