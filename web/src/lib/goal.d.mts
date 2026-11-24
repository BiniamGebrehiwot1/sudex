export const GOAL_MIN: number;
export const GOAL_MIN_SCOPED: number;
export interface GoalCheck {
  ok: boolean;
  length: number; // characters
  min: number;
  long: boolean;
  target: boolean;
}
export function checkGoal(goal: string, scoped: boolean): GoalCheck;
export const GOAL_PRESETS: { id: string; label: string; goal: string }[];
