import React, { act } from 'react'
import { createRoot } from 'react-dom/client'
import { renderToString } from 'react-dom/server'
import { describe, expect, it, vi } from 'vitest'
import { ThemeProvider } from '../context/ThemeContext'
import AlertsView from './Alerts'
import CyberDNAView from './CyberDNA'
import CyberTwinView from './CyberTwin'
import DevicesView from './Devices'
import EventsView from './Events'
import IncidentsView from './Incidents'
import NetworkView from './Network'
import { Overview } from './Overview'
import RiskIntelView from './RiskIntel'

vi.mock('../api/client', async (importOriginal) => {
  const actual = await importOriginal()
  const mocked = {}
  for (const key of Object.keys(actual)) {
    if (typeof actual[key] === 'function') {
      mocked[key] =
        key === 'getDashboardSummary' || key === 'getRiskSummary' || key === 'getTopology'
          ? () => Promise.resolve({ data: {} })
          : () => Promise.resolve({ data: [] })
    } else {
      mocked[key] = actual[key]
    }
  }
  return mocked
})

describe('React legacy pages smoke rendering', () => {
  it('renders core React SOC pages cleanly without runtime errors', async () => {
    globalThis.IS_REACT_ACT_ENVIRONMENT = true
    const pages = [
      <Overview key="overview" onNav={() => {}} />,
      <AlertsView key="alerts" onAlertChange={() => {}} />,
      <DevicesView key="devices" />,
      <IncidentsView key="incidents" />,
      <EventsView key="events" />,
      <NetworkView key="network" />,
      <CyberDNAView key="cyberdna" />,
      <CyberTwinView key="cybertwin" />,
      <RiskIntelView key="risk" />,
    ]

    for (const page of pages) {
      const html = renderToString(<ThemeProvider>{page}</ThemeProvider>)
      expect(html.length).toBeGreaterThan(0)
    }

    // Mount all 9 pages in JSDOM so useEffect data-fetch hooks execute cleanly
    for (const page of pages) {
      const container = document.createElement('div')
      document.body.appendChild(container)
      const root = createRoot(container)
      await act(async () => {
        root.render(<ThemeProvider>{page}</ThemeProvider>)
      })
      await act(async () => {
        root.unmount()
      })
      container.remove()
    }
  })
})
