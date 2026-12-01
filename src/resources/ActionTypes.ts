// src/resources/ActionTypes.ts
// Action types ("LOGIN", "SEND_MONEY", …) — what a user is asked to approve.
// Define them from code at start-up instead of clicking them into the Dashboard.
// (Before 4.0 this was `tq.actions`; `tq.actions` is Touchque Actions now.)

import { HttpClient } from '../core/HttpClient';

/** The Second Thought questions an action type can ask (at most two). */
export const SECOND_THOUGHT_QUESTIONS = [
  'someone_guiding',
  'safe_account',
  'remote_access',
  'asked_for_code',
  'support_call',
  'met_online',
  'promised_return',
  'know_recipient',
  'sim_in_hand',
] as const;

export type SecondThoughtQuestion = (typeof SECOND_THOUGHT_QUESTIONS)[number];

/**
 * The categories an action type can have. A fixed list, so the action type
 * statistics (dashboard → Action types → Statistics) group the same way for
 * every workspace. A request still names only its action type: the category
 * comes from the action type. The API matches them case-insensitively and
 * stores them lower-case.
 */
export const ACTION_TYPE_CATEGORIES = [
  'sign_in',
  'payment',
  'transfer',
  'account',
  'security',
  'data_access',
  'admin',
  'other',
] as const;

export type ActionTypeCategory = (typeof ACTION_TYPE_CATEGORIES)[number];

/**
 * Second Thought: short yes/no questions the phone asks before Approve, for
 * actions people get talked into ("Is someone on a call telling you to do
 * this right now?"). A risky answer never refuses: the approval comes back
 * `provisional: true`, the user's critical actions wait, and the phone asks
 * "Was this you?" later. Hold the action until it is reconfirmed.
 */
export interface SecondThought {
  questions: SecondThoughtQuestion[];
  /** Language on the phone (default `'tr'`). */
  locale?: 'tr' | 'en';
}

export interface ActionType {
  id: string;
  type: string;
  name: string;
  description: string;
  /** Critical actions always use number matching and never accept recovery / offline time-based codes. */
  critical: boolean;
  active: boolean;
  secondThought?: SecondThought | null;
  /** One of `ACTION_TYPE_CATEGORIES`, or `null` when none is set. Absent from older servers. */
  category?: ActionTypeCategory | null;
}

export interface DefineActionOptions {
  /** Shown on the phone and in the Dashboard (default: the slug). */
  name?: string;
  description?: string;
  /** Leave undefined to keep what the Dashboard has. */
  critical?: boolean;
  /** Questions the phone asks before Approve; `null` turns them off, undefined keeps what the Dashboard has. */
  secondThought?: SecondThought | null;
  /**
   * Groups the action type's statistics: one of `ACTION_TYPE_CATEGORIES`.
   * `null` clears it, undefined keeps what the Dashboard has. Any other value
   * is refused by the API: `TouchqueAPIError` 400 `invalid_request` with
   * `data.field === 'category'`.
   */
  category?: ActionTypeCategory | null;
}

export class ActionTypes {
  constructor(private readonly http: HttpClient) {}

  /**
   * Creates the action type, or updates its name, description, critical flag,
   * Second Thought questions and category.
   * Safe to call on every start-up: it never re-enables a type an admin disabled.
   *
   * @example
   * await tq.actionTypes.define('SEND_MONEY', { name: 'Send money', critical: true, category: 'transfer' });
   */
  async define(type: string, options: DefineActionOptions = {}): Promise<ActionType> {
    return this.http.post<ActionType>('/action-types', {
      type,
      name: options.name || type,
      ...(options.description !== undefined && { description: options.description }),
      ...(options.critical !== undefined && { critical: options.critical }),
      ...(options.secondThought !== undefined && { secondThought: options.secondThought }),
      ...(options.category !== undefined && { category: options.category }),
    });
  }

  async list(): Promise<ActionType[]> {
    return this.http.get<ActionType[]>('/action-types');
  }
}
