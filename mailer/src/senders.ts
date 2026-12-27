export const SENDERS = {
  'no-reply-auth': 'Gati Auth <no-reply@robot.ezegatica.com>',
  'alerts-robot': 'Alertas Sistemas <alerts@robot.ezegatica.com>',
  'alerts-qmp': 'Alertas Sistemas: qmp <alerts@robot.ezegatica.com>',
  'alerts-spotify': 'Alertas Sistemas: spotify <alerts@robot.ezegatica.com>',
  'no-reply-gastos': 'Gastos <no-reply@robot.ezegatica.com>',
  'no-reply-gati': 'Eze Gatica <no-reply@ezegatica.com>',
} as const;

export type SenderId = keyof typeof SENDERS;

export function isValidSenderId(value: string): value is SenderId {
  return Object.prototype.hasOwnProperty.call(SENDERS, value);
}

export function resolveSenderAddress(senderId: SenderId): string {
  return SENDERS[senderId];
}
