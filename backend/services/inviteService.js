// services/inviteService.js
import crypto from "node:crypto";
import { pool, query } from "../config/db.js";
import { hashPassword } from "../utils/hash.js";
import { sendMail } from "./emailService.js";
import { tenantInvite } from "./emailTemplates.js";
import AppError from "../utils/AppError.js";

const INVITE_TTL_HOURS = 72;

async function getLandlordName(landlordId) {
  const [rows] = await query(`SELECT full_name FROM users WHERE user_id = ?`, [
    landlordId,
  ]);
  return rows[0]?.full_name || "Your landlord";
}

/**
 * Validate a unit for assignment to a tenant of `landlordId`:
 * - unit exists
 * - unit's property belongs to landlordId
 * - unit.status = UNOCCUPIED
 * - unit has no PENDING/ACTIVE lease
 * Throws AppError on failure. Returns the unit row ({ unit_id, monthly_rent, landlord_id }).
 */
async function validateAssignableUnit(unitId, landlordId) {
  const [rows] = await query(
    `SELECT u.unit_id, u.status, u.monthly_rent, p.landlord_id,
            (SELECT COUNT(*) FROM leases l
              WHERE l.unit_id = u.unit_id
                AND l.lease_status IN ('PENDING','ACTIVE')) AS blockingLeases
       FROM units u
       JOIN properties p ON p.property_id = u.property_id
      WHERE u.unit_id = ?`,
    [Number(unitId)],
  );
  const unit = rows[0];
  if (!unit) throw new AppError(404, "Unit not found");
  if (unit.landlord_id !== landlordId)
    throw new AppError(403, "Unit does not belong to you");
  if (unit.status !== "UNOCCUPIED" || Number(unit.blockingLeases) > 0)
    throw new AppError(409, "Unit is not available", "UNIT_NOT_AVAILABLE");
  return unit;
}

/**
 * Set the tenant's active unit assignment: deactivate any existing active row
 * and insert a new one, in a transaction. If unitId is null, just deactivate
 * any existing active row.
 */
export async function assignUnit(
  tenantId,
  unitId,
  landlordId,
  assignedBy,
  notes = null,
) {
  const conn = await pool.getConnection();
  try {
    await conn.beginTransaction();

    // Verify tenant belongs to landlord
    const [tenantRows] = await conn.execute(
      `SELECT user_id, role, landlord_id FROM users WHERE user_id = ? FOR UPDATE`,
      [tenantId],
    );
    if (!tenantRows.length) throw new AppError(404, "Tenant not found");
    const tenant = tenantRows[0];
    if (tenant.role !== "TENANT")
      throw new AppError(400, "User is not a tenant");
    if (tenant.landlord_id !== landlordId)
      throw new AppError(403, "Tenant is not yours");

    if (unitId === null || unitId === undefined) {
      await conn.execute(
        `UPDATE tenant_unit_assignments SET is_active = 0
          WHERE tenant_id = ? AND is_active = 1`,
        [tenantId],
      );
      await conn.commit();
      return { tenantId, unitId: null };
    }

    // Validate unit inside the tx (lock it briefly to avoid race with a lease)
    const [unitRows] = await conn.execute(
      `SELECT u.unit_id, u.status, p.landlord_id,
              (SELECT COUNT(*) FROM leases l
                WHERE l.unit_id = u.unit_id
                  AND l.lease_status IN ('PENDING','ACTIVE')) AS blockingLeases
         FROM units u
         JOIN properties p ON p.property_id = u.property_id
        WHERE u.unit_id = ?
        FOR UPDATE`,
      [Number(unitId)],
    );
    if (!unitRows.length) throw new AppError(404, "Unit not found");
    const unit = unitRows[0];
    if (unit.landlord_id !== landlordId)
      throw new AppError(403, "Unit does not belong to you");
    if (unit.status !== "UNOCCUPIED" || Number(unit.blockingLeases) > 0)
      throw new AppError(409, "Unit is not available", "UNIT_NOT_AVAILABLE");

    await conn.execute(
      `UPDATE tenant_unit_assignments SET is_active = 0
        WHERE tenant_id = ? AND is_active = 1`,
      [tenantId],
    );
    const [insRes] = await conn.execute(
      `INSERT INTO tenant_unit_assignments
         (tenant_id, unit_id, landlord_id, assigned_by, is_active, notes)
       VALUES (?, ?, ?, ?, 1, ?)`,
      [tenantId, Number(unitId), landlordId, assignedBy, notes],
    );

    await conn.commit();
    return {
      assignmentId: insRes.insertId,
      tenantId,
      unitId: Number(unitId),
    };
  } catch (err) {
    await conn.rollback();
    throw err;
  } finally {
    conn.release();
  }
}

export async function inviteTenant(
  landlordId,
  { email, fullName, phone = null, unitId = null },
) {
  const normalizedEmail = String(email).toLowerCase().trim();

  // Validate optional unit BEFORE touching the users table
  let assignedUnit = null;
  if (unitId !== null && unitId !== undefined && unitId !== "") {
    assignedUnit = await validateAssignableUnit(unitId, landlordId);
  }

  const [existingRows] = await query(
    `SELECT user_id, account_status, deleted_at
       FROM users WHERE email = ?`,
    [normalizedEmail],
  );
  const existing = existingRows[0];

  let userId;
  let revived = false;

  if (existing) {
    if (existing.account_status !== "INVITED" && existing.deleted_at === null) {
      throw new AppError(409, "Email already registered", "EMAIL_EXISTS");
    }

    const placeholderPw = crypto.randomBytes(24).toString("hex");
    const passwordHash = await hashPassword(placeholderPw);
    const token = crypto.randomBytes(32).toString("hex");
    const expiresAt = new Date(Date.now() + INVITE_TTL_HOURS * 3600_000);

    await query(
      `UPDATE users
          SET full_name = ?, phone = ?, password_hash = ?, role = 'TENANT',
              account_status = 'INVITED', landlord_id = ?, invite_token = ?,
              invite_expires_at = ?, must_change_password = 1, deleted_at = NULL
        WHERE user_id = ?`,
      [
        fullName,
        phone,
        passwordHash,
        landlordId,
        token,
        expiresAt,
        existing.user_id,
      ],
    );

    userId = existing.user_id;
    revived = true;

    await sendInviteEmail({
      normalizedEmail,
      fullName,
      landlordId,
      token,
      expiresAt,
    });
  } else {
    const placeholderPw = crypto.randomBytes(24).toString("hex");
    const passwordHash = await hashPassword(placeholderPw);
    const token = crypto.randomBytes(32).toString("hex");
    const expiresAt = new Date(Date.now() + INVITE_TTL_HOURS * 3600_000);

    const [insRes] = await query(
      `INSERT INTO users
         (full_name, email, phone, password_hash, role, account_status,
          landlord_id, invite_token, invite_expires_at, must_change_password)
       VALUES (?, ?, ?, ?, 'TENANT', 'INVITED', ?, ?, ?, 1)`,
      [
        fullName,
        normalizedEmail,
        phone,
        passwordHash,
        landlordId,
        token,
        expiresAt,
      ],
    );
    userId = insRes.insertId;

    await sendInviteEmail({
      normalizedEmail,
      fullName,
      landlordId,
      token,
      expiresAt,
    });
  }

  // Apply unit assignment (best-effort after invite; validation already happened)
  let assignment = null;
  if (assignedUnit) {
    try {
      assignment = await assignUnit(
        userId,
        assignedUnit.unit_id,
        landlordId,
        landlordId,
        null,
      );
    } catch (err) {
      // Do not fail the invite if assignment fails — landlord can reassign later
      console.error("[invite] unit assignment failed:", err.message);
    }
  }

  return {
    userId,
    email: normalizedEmail,
    fullName,
    accountStatus: "INVITED",
    expiresAt: new Date(Date.now() + INVITE_TTL_HOURS * 3600_000),
    revived,
    assignment,
  };
}

async function sendInviteEmail({
  normalizedEmail,
  fullName,
  landlordId,
  token,
  expiresAt,
}) {
  const frontendBase = process.env.FRONTEND_URL || "http://localhost:3000";
  const inviteUrl = `${frontendBase}/accept-invite?token=${token}`;
  const landlordName = await getLandlordName(landlordId);
  const tpl = tenantInvite({
    name: fullName,
    landlordName,
    inviteUrl,
    expiresAt,
  });
  await sendMail({ to: normalizedEmail, ...tpl });
}

export async function resendInvite(landlordId, tenantId) {
  const [rows] = await query(
    `SELECT user_id, full_name, email, account_status, landlord_id
       FROM users WHERE user_id = ?`,
    [tenantId],
  );
  const user = rows[0];
  if (!user) throw new AppError(404, "Tenant not found");
  if (user.landlord_id !== landlordId) throw new AppError(403, "Forbidden");
  if (user.account_status !== "INVITED") {
    throw new AppError(409, "User is not in invited state");
  }

  const token = crypto.randomBytes(32).toString("hex");
  const expiresAt = new Date(Date.now() + INVITE_TTL_HOURS * 3600_000);

  await query(
    `UPDATE users SET invite_token = ?, invite_expires_at = ? WHERE user_id = ?`,
    [token, expiresAt, tenantId],
  );

  const inviteUrl = `${process.env.FRONTEND_URL || "http://localhost:3000"}/accept-invite?token=${token}`;
  const landlordName = await getLandlordName(landlordId);
  const tpl = tenantInvite({
    name: user.full_name,
    landlordName,
    inviteUrl,
    expiresAt,
  });
  await sendMail({ to: user.email, ...tpl });

  return { userId: tenantId, expiresAt };
}

export async function acceptInvite(token, newPassword) {
  if (!token || typeof token !== "string")
    throw new AppError(400, "token is required");
  if (!newPassword || newPassword.length < 6)
    throw new AppError(400, "password must be at least 6 characters");

  const [rows] = await query(
    `SELECT user_id, full_name, email, role, account_status,
            invite_expires_at, landlord_id
       FROM users WHERE invite_token = ?`,
    [token],
  );
  const user = rows[0];
  if (!user)
    throw new AppError(404, "Invalid or already-used invitation token");
  if (user.account_status !== "INVITED")
    throw new AppError(409, "Invitation already accepted", "ALREADY_ACCEPTED");
  if (new Date(user.invite_expires_at) < new Date())
    throw new AppError(
      410,
      "Invitation has expired — ask your landlord to resend",
      "INVITE_EXPIRED",
    );

  const passwordHash = await hashPassword(newPassword);

  await query(
    `UPDATE users
        SET password_hash = ?,
            account_status = 'ACTIVE',
            invite_token = NULL,
            invite_expires_at = NULL,
            must_change_password = 0
      WHERE user_id = ?`,
    [passwordHash, user.user_id],
  );

  return user;
}