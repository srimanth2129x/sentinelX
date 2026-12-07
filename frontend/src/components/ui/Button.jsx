import React from 'react'

const variants = {
  default: 'soc-control',
  primary: 'border-slate-900 bg-slate-900 text-white hover:bg-slate-800 dark:border-white dark:bg-white dark:text-black dark:hover:bg-zinc-200',
  danger: 'border-red-300 bg-red-50 text-red-700 hover:bg-red-100 dark:border-red-800 dark:bg-red-950/40 dark:text-red-300 dark:hover:bg-red-950/70',
}

export function Button({ className = '', variant = 'default', type = 'button', children, ...props }) {
  return (
    <button type={type} className={`${variants[variant] || variants.default} ${className}`} {...props}>
      {children}
    </button>
  )
}

export default Button
