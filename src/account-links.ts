import { codeError } from "./output.js";

type Row = Record<string, any>;

export type AccountLink = {
  accountId: string;
  memberId: string;
  matchedBy: "email" | "name";
  account: Row;
  member: Row;
};

export type AccountLinkPlan = {
  links: AccountLink[];
  needsReview: Row[];
};

/**
 * Oneleet links a newly detected account to a person who already exists, but it
 * does not look back when the person is added after the account. This finds the
 * accounts it missed. An email or name shared by several people never matches.
 */
export function planAccountLinks(accounts: Row[], members: Row[], options: { matchNames?: boolean } = {}): AccountLinkPlan {
  const byEmail = indexUnique(members, (member) => [member.user?.email, member.userPublic?.email].map(normalizeEmail));
  const byName = options.matchNames
    ? indexUnique(
        members.filter((member) => member.status !== "FORMER"),
        (member) => [normalizeName(member.name || member.user?.name || member.userPublic?.name)],
      )
    : new Map<string, Row | null>();

  const plan: AccountLinkPlan = { links: [], needsReview: [] };
  for (const account of accounts.filter(isUnreviewed)) {
    if (typeof account.id !== "string") throw codeError("CHECK_FAILED", "Oneleet returned an account without an id.");
    const emailMatch = byEmail.get(normalizeEmail(account.email));
    const member = emailMatch || byName.get(normalizeName(account.name));
    if (member) {
      plan.links.push({ accountId: account.id, memberId: member.id, matchedBy: emailMatch ? "email" : "name", account, member });
    } else {
      plan.needsReview.push(account);
    }
  }
  return plan;
}

/** Every unreviewed account with this email or username. One login often appears in several services. */
export function findUnreviewedAccounts(accounts: Row[], selector: string): Row[] {
  const wanted = normalizeEmail(selector);
  const matches = accounts.filter(isUnreviewed).filter((account) => [account.email, account.username].map(normalizeEmail).includes(wanted));
  if (!wanted || matches.length === 0) throw codeError("NOT_FOUND", "No unreviewed account has that email or username.");
  return matches;
}

export function findMemberByEmail(members: Row[], email: string): Row {
  const member = indexUnique(members, (row) => [row.user?.email, row.userPublic?.email].map(normalizeEmail)).get(normalizeEmail(email));
  if (!member) throw codeError("NOT_FOUND", "No single person has that email.");
  return member;
}

export function describeAccountLinkPlan(plan: AccountLinkPlan, options: { showIdentities?: boolean } = {}): Record<string, unknown> {
  return {
    summary: {
      unlinkedCount: plan.links.length + plan.needsReview.length,
      linkableCount: plan.links.length,
      matchedByEmail: plan.links.filter((link) => link.matchedBy === "email").length,
      matchedByName: plan.links.filter((link) => link.matchedBy === "name").length,
      needsReviewCount: plan.needsReview.length,
    },
    links: plan.links.map(({ account, member, matchedBy }) => ({
      source: sourceOf(account),
      matchedBy,
      ...(options.showIdentities ? { account: accountLabel(account), person: member.name || member.userPublic?.name || null } : {}),
    })),
    needsReview: plan.needsReview.map((account) => ({
      source: sourceOf(account),
      isActive: account.isActive ?? null,
      hasEmail: Boolean(account.email),
      ...(options.showIdentities ? { account: accountLabel(account) } : {}),
    })),
  };
}

function isUnreviewed(account: Row): boolean {
  return !account.tenantMemberId && !account.isIgnored && !account.isSnoozed;
}

function indexUnique(members: Row[], keysOf: (member: Row) => string[]): Map<string, Row | null> {
  const index = new Map<string, Row | null>();
  for (const member of members) {
    for (const key of new Set(keysOf(member))) {
      if (key) index.set(key, index.has(key) ? null : member);
    }
  }
  return index;
}

function normalizeEmail(value: unknown): string {
  return typeof value === "string" ? value.trim().toLowerCase() : "";
}

function normalizeName(value: unknown): string {
  return typeof value === "string" ? value.trim().replace(/\s+/g, " ").toLowerCase() : "";
}

function sourceOf(account: Row): string | null {
  return account.connection?.integration?.integrationType?.name || null;
}

function accountLabel(account: Row): string | null {
  return account.email || account.username || account.name || null;
}
