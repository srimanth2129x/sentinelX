import React from 'react'

export function PageHeader({ eyebrow, title, description, actions }) {
  return (
    <header className="mb-5 flex flex-wrap items-end justify-between gap-3">
      <div>
        {eyebrow && <p className="soc-label mb-1">{eyebrow}</p>}
        <h1 className="text-lg font-semibold tracking-tight text-slate-950 dark:text-text-primary">{title}</h1>
        {description && <p className="mt-1 text-xs text-slate-600 dark:text-text-secondary">{description}</p>}
      </div>
      {actions && <div className="flex items-center gap-2">{actions}</div>}
    </header>
  )
}

export default PageHeader
