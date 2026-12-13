import { errorResponse, jsonResponse } from './http';
import { authenticateRequest } from './session.helper';
import type { UserGroupRow } from './types';

function normalizeGroupId(raw: string): string {
	return raw
		.trim()
		.toLowerCase()
		.replace(/[^a-z0-9-_]+/g, '-')
		.replace(/^-+|-+$/g, '');
}

async function listGroups(env: Env, request: Request): Promise<Response> {
	const { results } = await env.USERS_DB.prepare(
		`SELECT g.id, g.name, g.description, g.created_at,
		        COUNT(m.user_id) AS member_count
		 FROM user_groups g
		 LEFT JOIN user_group_members m ON m.group_id = g.id
		 GROUP BY g.id
		 ORDER BY g.name ASC`
	).all<UserGroupRow & { member_count: number }>();

	return jsonResponse(
		{
			groups: results.map((row) => ({
				id: row.id,
				name: row.name,
				description: row.description,
				memberCount: Number(row.member_count ?? 0),
				createdAt: row.created_at,
			})),
		},
		200,
		request
	);
}

async function getGroupDetail(env: Env, groupId: string, request: Request): Promise<Response> {
	const group = await env.USERS_DB.prepare('SELECT * FROM user_groups WHERE id = ?')
		.bind(groupId)
		.first<UserGroupRow>();
	if (!group) {
		return errorResponse('Group not found', 404, request, 'GROUP_NOT_FOUND');
	}

	const { results: members } = await env.USERS_DB.prepare(
		`SELECT u.id, u.email, u.display_name, u.role, u.avatar_type, u.avatar_value, m.created_at AS added_at
		 FROM user_group_members m
		 JOIN users u ON u.id = m.user_id
		 WHERE m.group_id = ?
		 ORDER BY u.email ASC`
	)
		.bind(groupId)
		.all<{
			id: string;
			email: string;
			display_name: string | null;
			role: string;
			avatar_type: string;
			avatar_value: string | null;
			added_at: number;
		}>();

	return jsonResponse(
		{
			group: {
				id: group.id,
				name: group.name,
				description: group.description,
				createdAt: group.created_at,
				members: members.map((m) => ({
					id: m.id,
					email: m.email,
					name: m.display_name,
					role: m.role,
					avatarType: m.avatar_type,
					avatarValue: m.avatar_value,
					addedAt: m.added_at,
				})),
			},
		},
		200,
		request
	);
}

export async function handleGroupsRoute(
	request: Request,
	env: Env,
	pathname: string
): Promise<Response> {
	const auth = await authenticateRequest(request, env);
	if (!auth) {
		return errorResponse('Authentication required', 401, request);
	}
	if (auth.user.role !== 'admin') {
		return errorResponse('Admin access required', 403, request);
	}

	// GET /api/groups
	if (pathname === '/api/groups' && request.method === 'GET') {
		return listGroups(env, request);
	}

	// POST /api/groups
	if (pathname === '/api/groups' && request.method === 'POST') {
		const body = (await request.json().catch(() => null)) as { id?: string; name?: string; description?: string | null } | null;
		if (!body || !body.name?.trim()) {
			return errorResponse('Group name is required', 400, request, 'MISSING_NAME');
		}
		const name = body.name.trim();
		const id = normalizeGroupId(body.id?.trim() || name);
		if (!id) {
			return errorResponse('Invalid group id', 400, request, 'INVALID_GROUP_ID');
		}

		const existing = await env.USERS_DB.prepare(
			'SELECT id FROM user_groups WHERE id = ? OR LOWER(name) = LOWER(?)'
		)
			.bind(id, name)
			.first<{ id: string }>();
		if (existing) {
			return errorResponse('A group with this name or id already exists', 409, request, 'GROUP_EXISTS');
		}

		const now = Math.floor(Date.now() / 1000);
		await env.USERS_DB.prepare(
			'INSERT INTO user_groups (id, name, description, created_at) VALUES (?, ?, ?, ?)'
		)
			.bind(id, name, body.description?.trim() || null, now)
			.run();

		return jsonResponse(
			{
				group: {
					id,
					name,
					description: body.description?.trim() || null,
					memberCount: 0,
					createdAt: now,
				},
			},
			201,
			request
		);
	}

	// /api/groups/:id/members/:userId
	const memberDeleteMatch = pathname.match(/^\/api\/groups\/([^/]+)\/members\/([^/]+)$/);
	if (memberDeleteMatch && request.method === 'DELETE') {
		const groupId = decodeURIComponent(memberDeleteMatch[1]);
		const userId = decodeURIComponent(memberDeleteMatch[2]);
		await env.USERS_DB.prepare('DELETE FROM user_group_members WHERE group_id = ? AND user_id = ?')
			.bind(groupId, userId)
			.run();
		return getGroupDetail(env, groupId, request);
	}

	// /api/groups/:id/members
	const membersMatch = pathname.match(/^\/api\/groups\/([^/]+)\/members$/);
	if (membersMatch) {
		const groupId = decodeURIComponent(membersMatch[1]);
		if (request.method === 'POST') {
			const group = await env.USERS_DB.prepare('SELECT id FROM user_groups WHERE id = ?')
				.bind(groupId)
				.first<{ id: string }>();
			if (!group) {
				return errorResponse('Group not found', 404, request, 'GROUP_NOT_FOUND');
			}

			const body = (await request.json().catch(() => null)) as { userId?: string; email?: string } | null;
			let targetUserId = body?.userId?.trim();
			if (!targetUserId && body?.email?.trim()) {
				const byEmail = await env.USERS_DB.prepare('SELECT id FROM users WHERE LOWER(email) = LOWER(?)')
					.bind(body.email.trim())
					.first<{ id: string }>();
				targetUserId = byEmail?.id;
			}
			if (!targetUserId) {
				return errorResponse('userId or valid email is required', 400, request, 'MISSING_USER');
			}

			const userRow = await env.USERS_DB.prepare('SELECT id FROM users WHERE id = ?')
				.bind(targetUserId)
				.first<{ id: string }>();
			if (!userRow) {
				return errorResponse('User not found', 404, request, 'USER_NOT_FOUND');
			}

			await env.USERS_DB.prepare(
				`INSERT INTO user_group_members (group_id, user_id, added_by, created_at)
				 VALUES (?, ?, ?, ?)
				 ON CONFLICT(group_id, user_id) DO NOTHING`
			)
				.bind(groupId, targetUserId, auth.user.email, Math.floor(Date.now() / 1000))
				.run();

			return getGroupDetail(env, groupId, request);
		}
	}

	// /api/groups/:id
	const idMatch = pathname.match(/^\/api\/groups\/([^/]+)$/);
	if (idMatch) {
		const groupId = decodeURIComponent(idMatch[1]);
		if (request.method === 'GET') {
			return getGroupDetail(env, groupId, request);
		}
		if (request.method === 'PUT' || request.method === 'PATCH') {
			const body = (await request.json().catch(() => null)) as { name?: string; description?: string | null } | null;
			const existing = await env.USERS_DB.prepare('SELECT * FROM user_groups WHERE id = ?')
				.bind(groupId)
				.first<UserGroupRow>();
			if (!existing) {
				return errorResponse('Group not found', 404, request, 'GROUP_NOT_FOUND');
			}
			const nextName = body?.name?.trim() || existing.name;
			const nextDesc =
				body && body.description !== undefined ? (body.description?.trim() || null) : existing.description;
			await env.USERS_DB.prepare('UPDATE user_groups SET name = ?, description = ? WHERE id = ?')
				.bind(nextName, nextDesc, groupId)
				.run();
			return getGroupDetail(env, groupId, request);
		}
		if (request.method === 'DELETE') {
			const res = await env.USERS_DB.prepare('DELETE FROM user_groups WHERE id = ?')
				.bind(groupId)
				.run();
			if ((res.meta.changes ?? 0) === 0) {
				return errorResponse('Group not found', 404, request, 'GROUP_NOT_FOUND');
			}
			return jsonResponse({ deleted: true, id: groupId }, 200, request);
		}
	}

	return errorResponse('Not Found', 404, request, 'NOT_FOUND');
}
