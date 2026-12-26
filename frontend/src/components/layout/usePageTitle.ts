import { useMatches } from 'react-router-dom'
import { useIncident } from '@/features/incidents/hooks'

export interface RouteHandle {
  title: string
  incident?: boolean // the :id in the path is an incident: name it by what it is
}

/** Title of the deepest matched route that declares `handle.title`. */
export function usePageTitle(): string {
  const match = useMatches().findLast((m) => (m.handle as RouteHandle | undefined)?.title)
  const handle = match?.handle as RouteHandle | undefined
  const id = handle?.incident ? (match?.params.id ?? '') : ''
  const { data } = useIncident(id) // the page's own query: nothing is fetched twice
  if (id) return data?.technique_name ?? `Incident ${id.slice(0, 8)}`
  return handle?.title ?? 'Drishti'
}
