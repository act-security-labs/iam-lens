import { equalsIgnoreCase, isServicePrincipal } from '@actsecurity/iam-utils'

/**
 * Finds the (action, service principal) pairs a `servicePrincipalsByAction` map adds to a request.
 *
 * @param actions The actions the request tests.
 * @param servicePrincipalsByAction Service principal names to test, keyed by action.
 * @param isAlreadyTested Whether the request already tests a principal on an action.
 * @returns The actions to test for each added service principal, spelled as in `actions`, and
 * the listed entries that are not service principals.
 */
export function servicePrincipalActionsToSimulate(
  actions: string[],
  servicePrincipalsByAction: Record<string, string[]>,
  isAlreadyTested: (principal: string, action: string) => boolean
): { actionsByServicePrincipal: Map<string, Set<string>>; notServicePrincipals: string[] } {
  const actionsByServicePrincipal = new Map<string, Set<string>>()
  const notServicePrincipals = new Set<string>()

  for (const [listedAction, principals] of Object.entries(servicePrincipalsByAction)) {
    const action = actions.find((requested) => equalsIgnoreCase(requested, listedAction))
    if (!action) continue

    for (const principal of principals) {
      if (isAlreadyTested(principal, action)) continue

      if (!isServicePrincipal(principal)) {
        notServicePrincipals.add(principal)
        continue
      }

      const principalActions = actionsByServicePrincipal.get(principal) ?? new Set<string>()
      actionsByServicePrincipal.set(principal, principalActions.add(action))
    }
  }

  return { actionsByServicePrincipal, notServicePrincipals: Array.from(notServicePrincipals) }
}
