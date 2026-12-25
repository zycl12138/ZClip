//! 无账号平等设备组与签名成员变更状态机。
//!
//! 核心不变量：
//! - 每台设备首次启动自动生成单机创世记录（`Genesis`），无需账号或唯一管理设备；
//! - 所有有效成员平等拥有邀请（`Add`）、移除（`Remove`）、退出（`Exit`）和补充认可（`Approval`）权限；
//! - 删除标记精确作用于 `membership_id`：删掉 `c1` 后重新配对产生的 `c2` 不受 `c1` 删除影响；
//! - 确定性合并：任意乱序、重复、分批输入的合法记录集合，求值后必然收敛到完全一致的成员视图；
//! - 并发邀请安全隔离：若邀请人在并发中被移除且其 `Add` 未被确认先于移除发生，则先隔离在待确认列表中，
//!   需由存续有效成员签发 `Approval` 后方可生效，绝不静默授予内容收发权限。

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use zclip_crypto::canonical::canonical_digest;
use zclip_crypto::identity::{derive_device_id, DeviceKeyMaterial, DevicePublicIdentity};
use zclip_crypto::signing::{sign_canonical, verify_canonical};

use crate::types::{
    DeviceId, Digest32, GroupId, MembershipId, OperationId, Signature64, MAX_GROUP_MEMBERS,
    MAX_MEMBERSHIP_LOG_RECORDS, MAX_RECORD_DEPS, PROTOCOL_VERSION,
};
use crate::{ProtocolError, ProtocolResult};

/// 创世组核心元数据，用于确定性派生 `GroupId`。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupGenesisCore {
    /// 协议版本标识（固定 `zclip/v2`）。
    pub version: String,
    /// 创始设备签名公钥。
    #[serde(with = "serde_bytes")]
    pub founder_signing_key: [u8; 32],
    /// 创始随机盐值（确保同一台设备多次重置单机组产生不同 `GroupId`）。
    #[serde(with = "serde_bytes")]
    pub group_salt: [u8; 16],
    /// 创建时间戳（Unix 毫秒）。
    pub created_at_ms: u64,
}

impl GroupGenesisCore {
    /// 由创世核心确定性派生 16 字节 `GroupId`。
    pub fn derive_group_id(&self) -> ProtocolResult<GroupId> {
        let digest = canonical_digest(self)?;
        let mut id = [0u8; 16];
        id.copy_from_slice(&digest[..16]);
        Ok(GroupId(id))
    }
}

/// 创世成员记录（单机首启自动生成）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MembershipGenesis {
    /// 不可变操作标识。
    pub op_id: OperationId,
    /// 组标识（必须与 `core.derive_group_id()` 一致）。
    pub group_id: GroupId,
    /// 创始成员的首轮入组标识。
    pub membership_id: MembershipId,
    /// 创始设备公开身份。
    pub subject: DevicePublicIdentity,
    /// 展示名称（仅用于界面展示，不参与信任判定）。
    pub display_name: String,
    /// 创世核心。
    pub core: GroupGenesisCore,
    /// 创始设备对本记录的自签名（同时完成公钥绑定）。
    pub subject_signature: Signature64,
}

#[derive(Serialize)]
struct UnsignedGenesis<'a> {
    op_id: OperationId,
    group_id: GroupId,
    membership_id: MembershipId,
    subject: &'a DevicePublicIdentity,
    display_name: &'a str,
    core: &'a GroupGenesisCore,
}

/// 邀请加入记录（须经邀请方与被邀请方双签确认）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MembershipAdd {
    /// 不可变操作标识。
    pub op_id: OperationId,
    /// 所属同步组。
    pub group_id: GroupId,
    /// 本轮成功入组的随机唯一标识。
    pub membership_id: MembershipId,
    /// 被邀请设备的公开身份。
    pub subject: DevicePublicIdentity,
    /// 被邀请设备的展示名称。
    pub display_name: String,
    /// 邀请人当前的入组标识。
    pub inviter_membership_id: MembershipId,
    /// 因果前置依赖记录摘要列表（最多 16 条）。
    pub deps: Vec<Digest32>,
    /// 创建时间戳（Unix 毫秒）。
    pub created_at_ms: u64,
    /// 邀请方 Ed25519 签名。
    pub inviter_signature: Signature64,
    /// 被邀请方 Ed25519 签名（证明被邀请方本人确认加入并绑定其 `agreement_public_key`）。
    pub subject_signature: Signature64,
}

#[derive(Serialize)]
struct UnsignedAdd<'a> {
    op_id: OperationId,
    group_id: GroupId,
    membership_id: MembershipId,
    subject: &'a DevicePublicIdentity,
    display_name: &'a str,
    inviter_membership_id: MembershipId,
    deps: &'a [Digest32],
    created_at_ms: u64,
}

/// 存续有效成员对隔离邀请的补充认可记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MembershipApproval {
    /// 不可变操作标识。
    pub op_id: OperationId,
    /// 所属同步组。
    pub group_id: GroupId,
    /// 被认可的 `MembershipAdd` 规范摘要。
    pub target_add_digest: Digest32,
    /// 被认可的新成员入组标识（防止摘要混淆）。
    pub target_membership_id: MembershipId,
    /// 批准人的入组标识。
    pub approver_membership_id: MembershipId,
    /// 因果前置依赖。
    pub deps: Vec<Digest32>,
    /// 创建时间戳（Unix 毫秒）。
    pub created_at_ms: u64,
    /// 批准人 Ed25519 签名。
    pub signature: Signature64,
}

#[derive(Serialize)]
struct UnsignedApproval<'a> {
    op_id: OperationId,
    group_id: GroupId,
    target_add_digest: Digest32,
    target_membership_id: MembershipId,
    approver_membership_id: MembershipId,
    deps: &'a [Digest32],
    created_at_ms: u64,
}

/// 移除某成员指定入组身份的签名删除标记。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MembershipRemove {
    /// 不可变操作标识。
    pub op_id: OperationId,
    /// 所属同步组。
    pub group_id: GroupId,
    /// 被移除的精确入组标识（不影响该设备未来重新配对产生的新 ID）。
    pub target_membership_id: MembershipId,
    /// 执行移除的操作人入组标识。
    pub actor_membership_id: MembershipId,
    /// 因果前置依赖（若包含某 `Add` 摘要则证明该 `Add` 发生在本次移除之前）。
    pub deps: Vec<Digest32>,
    /// 创建时间戳（Unix 毫秒）。
    pub created_at_ms: u64,
    /// 操作人 Ed25519 签名。
    pub signature: Signature64,
}

#[derive(Serialize)]
struct UnsignedRemove<'a> {
    op_id: OperationId,
    group_id: GroupId,
    target_membership_id: MembershipId,
    actor_membership_id: MembershipId,
    deps: &'a [Digest32],
    created_at_ms: u64,
}

/// 成员主动退组记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MembershipExit {
    /// 不可变操作标识。
    pub op_id: OperationId,
    /// 所属同步组。
    pub group_id: GroupId,
    /// 退出者的入组标识。
    pub membership_id: MembershipId,
    /// 因果前置依赖。
    pub deps: Vec<Digest32>,
    /// 创建时间戳（Unix 毫秒）。
    pub created_at_ms: u64,
    /// 退出者本人 Ed25519 签名。
    pub signature: Signature64,
}

#[derive(Serialize)]
struct UnsignedExit<'a> {
    op_id: OperationId,
    group_id: GroupId,
    membership_id: MembershipId,
    deps: &'a [Digest32],
    created_at_ms: u64,
}

/// 不可变成员变更记录枚举（按 `op_id` 幂等合并）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MembershipRecord {
    /// 创世记录。
    Genesis(MembershipGenesis),
    /// 双方确认的新成员加入记录。
    Add(MembershipAdd),
    /// 存续成员补充认可记录。
    Approval(MembershipApproval),
    /// 移除成员删除标记。
    Remove(MembershipRemove),
    /// 主动退出删除标记。
    Exit(MembershipExit),
}

impl MembershipRecord {
    /// 返回记录的唯一操作标识。
    pub fn op_id(&self) -> OperationId {
        match self {
            Self::Genesis(r) => r.op_id,
            Self::Add(r) => r.op_id,
            Self::Approval(r) => r.op_id,
            Self::Remove(r) => r.op_id,
            Self::Exit(r) => r.op_id,
        }
    }

    /// 返回记录所属的组标识。
    pub fn group_id(&self) -> GroupId {
        match self {
            Self::Genesis(r) => r.group_id,
            Self::Add(r) => r.group_id,
            Self::Approval(r) => r.group_id,
            Self::Remove(r) => r.group_id,
            Self::Exit(r) => r.group_id,
        }
    }

    /// 计算本条记录未签名体的规范 SHA-256 摘要（用于 `deps` 与 `target_add_digest` 引用）。
    pub fn unsigned_digest(&self) -> ProtocolResult<Digest32> {
        let digest = match self {
            Self::Genesis(r) => canonical_digest(&UnsignedGenesis {
                op_id: r.op_id,
                group_id: r.group_id,
                membership_id: r.membership_id,
                subject: &r.subject,
                display_name: &r.display_name,
                core: &r.core,
            })?,
            Self::Add(r) => canonical_digest(&UnsignedAdd {
                op_id: r.op_id,
                group_id: r.group_id,
                membership_id: r.membership_id,
                subject: &r.subject,
                display_name: &r.display_name,
                inviter_membership_id: r.inviter_membership_id,
                deps: &r.deps,
                created_at_ms: r.created_at_ms,
            })?,
            Self::Approval(r) => canonical_digest(&UnsignedApproval {
                op_id: r.op_id,
                group_id: r.group_id,
                target_add_digest: r.target_add_digest,
                target_membership_id: r.target_membership_id,
                approver_membership_id: r.approver_membership_id,
                deps: &r.deps,
                created_at_ms: r.created_at_ms,
            })?,
            Self::Remove(r) => canonical_digest(&UnsignedRemove {
                op_id: r.op_id,
                group_id: r.group_id,
                target_membership_id: r.target_membership_id,
                actor_membership_id: r.actor_membership_id,
                deps: &r.deps,
                created_at_ms: r.created_at_ms,
            })?,
            Self::Exit(r) => canonical_digest(&UnsignedExit {
                op_id: r.op_id,
                group_id: r.group_id,
                membership_id: r.membership_id,
                deps: &r.deps,
                created_at_ms: r.created_at_ms,
            })?,
        };
        Ok(Digest32(digest))
    }

    /// 构造并签署创世记录。
    pub fn create_genesis(
        founder: &DeviceKeyMaterial,
        display_name: impl Into<String>,
        created_at_ms: u64,
    ) -> ProtocolResult<Self> {
        let subject = founder.public_identity();
        let core = GroupGenesisCore {
            version: PROTOCOL_VERSION.to_string(),
            founder_signing_key: subject.signing_public_key,
            group_salt: zclip_crypto::random_bytes::<16>(),
            created_at_ms,
        };
        let group_id = core.derive_group_id()?;
        let op_id = OperationId::random();
        let membership_id = MembershipId::random();
        let display_name = display_name.into();

        let unsigned = UnsignedGenesis {
            op_id,
            group_id,
            membership_id,
            subject: &subject,
            display_name: &display_name,
            core: &core,
        };
        let sig = sign_canonical(
            &founder.signing_key(),
            "membership-genesis",
            "subject",
            &unsigned,
        )?;
        Ok(Self::Genesis(MembershipGenesis {
            op_id,
            group_id,
            membership_id,
            subject,
            display_name,
            core,
            subject_signature: Signature64(sig),
        }))
    }

    /// 构造并由邀请方与被邀请方双签的成员加入记录。
    #[allow(clippy::too_many_arguments)]
    pub fn create_add(
        group_id: GroupId,
        inviter_membership_id: MembershipId,
        inviter: &DeviceKeyMaterial,
        subject_keys: &DeviceKeyMaterial,
        display_name: impl Into<String>,
        deps: Vec<Digest32>,
        created_at_ms: u64,
    ) -> ProtocolResult<Self> {
        check_deps_budget(&deps)?;
        let subject = subject_keys.public_identity();
        let op_id = OperationId::random();
        let membership_id = MembershipId::random();
        let display_name = display_name.into();

        let unsigned = UnsignedAdd {
            op_id,
            group_id,
            membership_id,
            subject: &subject,
            display_name: &display_name,
            inviter_membership_id,
            deps: &deps,
            created_at_ms,
        };
        let inviter_sig = sign_canonical(
            &inviter.signing_key(),
            "membership-add",
            "inviter",
            &unsigned,
        )?;
        let subject_sig = sign_canonical(
            &subject_keys.signing_key(),
            "membership-add",
            "subject",
            &unsigned,
        )?;

        Ok(Self::Add(MembershipAdd {
            op_id,
            group_id,
            membership_id,
            subject,
            display_name,
            inviter_membership_id,
            deps,
            created_at_ms,
            inviter_signature: Signature64(inviter_sig),
            subject_signature: Signature64(subject_sig),
        }))
    }

    /// 构造并签署存续成员对隔离加入记录的补充认可。
    pub fn create_approval(
        group_id: GroupId,
        target_add: &MembershipAdd,
        approver_membership_id: MembershipId,
        approver: &DeviceKeyMaterial,
        deps: Vec<Digest32>,
        created_at_ms: u64,
    ) -> ProtocolResult<Self> {
        check_deps_budget(&deps)?;
        let target_add_digest = MembershipRecord::Add(target_add.clone()).unsigned_digest()?;
        let op_id = OperationId::random();
        let unsigned = UnsignedApproval {
            op_id,
            group_id,
            target_add_digest,
            target_membership_id: target_add.membership_id,
            approver_membership_id,
            deps: &deps,
            created_at_ms,
        };
        let sig = sign_canonical(
            &approver.signing_key(),
            "membership-approval",
            "approver",
            &unsigned,
        )?;
        Ok(Self::Approval(MembershipApproval {
            op_id,
            group_id,
            target_add_digest,
            target_membership_id: target_add.membership_id,
            approver_membership_id,
            deps,
            created_at_ms,
            signature: Signature64(sig),
        }))
    }

    /// 构造并签署针对指定 `membership_id` 的移除记录。
    pub fn create_remove(
        group_id: GroupId,
        target_membership_id: MembershipId,
        actor_membership_id: MembershipId,
        actor: &DeviceKeyMaterial,
        deps: Vec<Digest32>,
        created_at_ms: u64,
    ) -> ProtocolResult<Self> {
        check_deps_budget(&deps)?;
        let op_id = OperationId::random();
        let unsigned = UnsignedRemove {
            op_id,
            group_id,
            target_membership_id,
            actor_membership_id,
            deps: &deps,
            created_at_ms,
        };
        let sig = sign_canonical(
            &actor.signing_key(),
            "membership-remove",
            "actor",
            &unsigned,
        )?;
        Ok(Self::Remove(MembershipRemove {
            op_id,
            group_id,
            target_membership_id,
            actor_membership_id,
            deps,
            created_at_ms,
            signature: Signature64(sig),
        }))
    }

    /// 构造并签署主动退出记录。
    pub fn create_exit(
        group_id: GroupId,
        membership_id: MembershipId,
        member: &DeviceKeyMaterial,
        deps: Vec<Digest32>,
        created_at_ms: u64,
    ) -> ProtocolResult<Self> {
        check_deps_budget(&deps)?;
        let op_id = OperationId::random();
        let unsigned = UnsignedExit {
            op_id,
            group_id,
            membership_id,
            deps: &deps,
            created_at_ms,
        };
        let sig = sign_canonical(
            &member.signing_key(),
            "membership-exit",
            "member",
            &unsigned,
        )?;
        Ok(Self::Exit(MembershipExit {
            op_id,
            group_id,
            membership_id,
            deps,
            created_at_ms,
            signature: Signature64(sig),
        }))
    }
}

/// 已生效成员的运行期快照信息。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberInfo {
    /// 入组唯一标识。
    pub membership_id: MembershipId,
    /// 设备公开身份（含签名公钥和协商公钥）。
    pub identity: DevicePublicIdentity,
    /// 展示名称。
    pub display_name: String,
    /// 对应的加入或创世记录摘要（用于后续变更填写 `deps`）。
    pub record_digest: Digest32,
}

impl MemberInfo {
    /// 返回强类型 `DeviceId`。
    pub fn device_id(&self) -> DeviceId {
        DeviceId(self.identity.device_id)
    }
}

/// 隔离中的待确认加入记录（邀请人在并发中被移除，尚未获得存续成员补充认可）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuarantinedAdd {
    /// 对应的原始加入记录。
    pub record: MembershipAdd,
    /// 记录未签名规范摘要。
    pub digest: Digest32,
}

/// 对等设备组确定性求值后的成员视图。
#[derive(Debug, Clone)]
pub struct GroupState {
    /// 所属同步组标识。
    pub group_id: GroupId,
    /// 当前有效成员（`membership_id -> MemberInfo`）。
    pub active_members: BTreeMap<MembershipId, MemberInfo>,
    /// 历史上曾有效但已被移除或退出的入组标识集合（删除标记永久保留，防旧记录复活）。
    pub removed_memberships: BTreeSet<MembershipId>,
    /// 被隔离、待存续成员补充认可的新加入请求（绝不授予内容收发权限）。
    pub quarantined_adds: BTreeMap<MembershipId, QuarantinedAdd>,
    /// 当前状态所见的所有已验证记录摘要（作为下次发起新变更的因果前沿 `deps`）。
    pub frontier_digests: Vec<Digest32>,
}

impl GroupState {
    /// 判断指定 `membership_id` 当前是否有效。
    pub fn is_active(&self, membership_id: &MembershipId) -> bool {
        self.active_members.contains_key(membership_id)
    }

    /// 列出除自身 `self_membership_id` 外的所有当前有效成员。
    pub fn peer_members(&self, self_membership_id: &MembershipId) -> Vec<&MemberInfo> {
        self.active_members
            .iter()
            .filter(|(mid, _)| *mid != self_membership_id)
            .map(|(_, info)| info)
            .collect()
    }

    /// 获取用于构造下一条变更记录的有界因果依赖列表（不超过 `MAX_RECORD_DEPS`）。
    pub fn next_deps(&self) -> Vec<Digest32> {
        self.frontier_digests
            .iter()
            .take(MAX_RECORD_DEPS)
            .copied()
            .collect()
    }
}

/// 对任意顺序、允许重复的成员变更记录集合执行确定性验签与授权状态机求值。
///
/// 相同有效记录集合无论到达次序、重传次数或分批方式如何，均产生完全一致的 `GroupState`。
pub fn evaluate_group_records(records: &[MembershipRecord]) -> ProtocolResult<GroupState> {
    if records.len() > MAX_MEMBERSHIP_LOG_RECORDS {
        return Err(ProtocolError::BudgetExceeded(format!(
            "成员记录总数 {} 超出上限 {MAX_MEMBERSHIP_LOG_RECORDS}",
            records.len()
        )));
    }

    // 1. 按 op_id 幂等去重并检测同 op_id 篡改冲突。
    let mut unique_by_op: BTreeMap<OperationId, &MembershipRecord> = BTreeMap::new();
    for rec in records {
        if let Some(prev) = unique_by_op.get(&rec.op_id()) {
            if *prev != rec {
                return Err(ProtocolError::ConflictingOperation(format!(
                    "相同 op_id {} 出现不同成员记录内容",
                    rec.op_id()
                )));
            }
            continue;
        }
        unique_by_op.insert(rec.op_id(), rec);
    }

    // 2. 定位并校验唯一合法的创世记录。
    let mut genesis_opt: Option<&MembershipGenesis> = None;
    for rec in unique_by_op.values() {
        if let MembershipRecord::Genesis(g) = rec {
            if genesis_opt.is_some() {
                return Err(ProtocolError::ConflictingOperation(
                    "检测到多条创世记录".to_string(),
                ));
            }
            verify_genesis(g)?;
            genesis_opt = Some(g);
        }
    }
    let genesis = genesis_opt.ok_or(ProtocolError::MissingGenesis)?;
    let group_id = genesis.group_id;
    let genesis_digest = MembershipRecord::Genesis(genesis.clone()).unsigned_digest()?;

    // 3. 按类型收集同组记录（错组记录直接拒绝）。
    let mut adds: Vec<(&MembershipAdd, Digest32)> = Vec::new();
    let mut approvals: Vec<(&MembershipApproval, Digest32)> = Vec::new();
    let mut removes: Vec<(&MembershipRemove, Digest32)> = Vec::new();
    let mut exits: Vec<(&MembershipExit, Digest32)> = Vec::new();

    for rec in unique_by_op.values() {
        if rec.group_id() != group_id {
            return Err(ProtocolError::BindingMismatch(format!(
                "记录 {} 所属组 {} 与当前组 {} 不匹配",
                rec.op_id(),
                rec.group_id(),
                group_id
            )));
        }
        let digest = rec.unsigned_digest()?;
        match rec {
            MembershipRecord::Genesis(_) => {}
            MembershipRecord::Add(r) => {
                check_deps_budget(&r.deps)?;
                verify_add_subject_signature(r)?;
                adds.push((r, digest));
            }
            MembershipRecord::Approval(r) => {
                check_deps_budget(&r.deps)?;
                approvals.push((r, digest));
            }
            MembershipRecord::Remove(r) => {
                check_deps_budget(&r.deps)?;
                removes.push((r, digest));
            }
            MembershipRecord::Exit(r) => {
                check_deps_budget(&r.deps)?;
                exits.push((r, digest));
            }
        }
    }

    // 4. 构造「历史上曾经持有有效身份的成员表（含公钥）」用于验签与不动点收敛。
    //    注意：一条 Add 必须先通过 inviter 验签，且判断 inviter 是否在并发中被移除。
    let mut ever_known: BTreeMap<MembershipId, MemberInfo> = BTreeMap::new();
    ever_known.insert(
        genesis.membership_id,
        MemberInfo {
            membership_id: genesis.membership_id,
            identity: genesis.subject,
            display_name: genesis.display_name.clone(),
            record_digest: genesis_digest,
        },
    );

    // 因果可达性（用于判断某 Remove/Exit 是否已明确观测到早先的 Add）。
    let mut record_deps_map: BTreeMap<Digest32, Vec<Digest32>> = BTreeMap::new();
    for (r, d) in &adds {
        record_deps_map.insert(*d, r.deps.clone());
    }
    for (r, d) in &approvals {
        record_deps_map.insert(*d, r.deps.clone());
    }
    for (r, d) in &removes {
        record_deps_map.insert(*d, r.deps.clone());
    }
    for (r, d) in &exits {
        record_deps_map.insert(*d, r.deps.clone());
    }

    // 阶段 4a：先按签名链展开全部潜在已验签成员（只看签名合法性，尚不授予最终生效权限），
    // 以便准确收集针对邀请人的合法删除标记。
    let mut sig_verified_adds: BTreeMap<MembershipId, (&MembershipAdd, Digest32)> = BTreeMap::new();
    let mut sig_verified_members = ever_known.clone();
    loop {
        let mut progressed = false;
        for (add, digest) in &adds {
            if sig_verified_members.contains_key(&add.membership_id) {
                continue;
            }
            if let Some(inviter) = sig_verified_members.get(&add.inviter_membership_id) {
                if verify_add_inviter_signature(add, &inviter.identity.signing_public_key).is_ok() {
                    sig_verified_adds.insert(add.membership_id, (*add, *digest));
                    sig_verified_members.insert(
                        add.membership_id,
                        MemberInfo {
                            membership_id: add.membership_id,
                            identity: add.subject,
                            display_name: add.display_name.clone(),
                            record_digest: *digest,
                        },
                    );
                    progressed = true;
                }
            }
        }
        if !progressed {
            break;
        }
    }

    // 阶段 4b：不动点求值「真正获得授权的成员集合」与「合法删除标记集合」。
    // 规则：
    // - 创世成员天然获授权；
    // - Remove / Exit 只要由当前 ever_authorized 成员签名即合法生效，记录其触发删除的摘要集合；
    // - 一条已验签的 Add：
    //   1) 若 inviter 属于 ever_authorized 且未被任何合法 Remove/Exit 撤销 -> 直接授权；
    //   2) 若 inviter 已被撤销，但所有针对 inviter 的 Remove/Exit 在因果图上都晚于该 Add
    //      （说明该成员早先已合法入组，邀请人是后来才离开或被移除）-> 保留其历史有效授权；
    //   3) 否则（邀请人并发被删，无法证明 Add 早于 Remove），若存在任一“当前未被删除的存续有效成员”
    //      签发了指向该 Add 的合法 Approval -> 经补充认可转正授权；
    //   4) 否则保持隔离在 quarantined_adds，绝不加入 ever_authorized。
    let mut ever_authorized: BTreeMap<MembershipId, MemberInfo> = ever_known;
    // target_membership_id -> 导致其被移除/退出的合法删除记录摘要列表
    let mut removal_causes: BTreeMap<MembershipId, Vec<Digest32>> = BTreeMap::new();
    let mut accepted_digests: BTreeSet<Digest32> = BTreeSet::from([genesis_digest]);

    loop {
        let mut progressed = false;

        // 收集当前所有已授权成员签发的有效 Remove 与 Exit。
        for (rem, digest) in &removes {
            if let Some(actor) = ever_authorized.get(&rem.actor_membership_id) {
                if verify_remove_signature(rem, &actor.identity.signing_public_key).is_ok() {
                    let causes = removal_causes.entry(rem.target_membership_id).or_default();
                    if !causes.contains(digest) {
                        causes.push(*digest);
                        accepted_digests.insert(*digest);
                        progressed = true;
                    }
                }
            }
        }
        for (ex, digest) in &exits {
            if let Some(member) = ever_authorized.get(&ex.membership_id) {
                if verify_exit_signature(ex, &member.identity.signing_public_key).is_ok() {
                    let causes = removal_causes.entry(ex.membership_id).or_default();
                    if !causes.contains(digest) {
                        causes.push(*digest);
                        accepted_digests.insert(*digest);
                        progressed = true;
                    }
                }
            }
        }

        // 计算当前“尚未被移除的存续有效成员”集合，用于校验补充认可 Approval。
        let surviving_approvers: BTreeMap<MembershipId, [u8; 32]> = ever_authorized
            .iter()
            .filter(|(mid, _)| !removal_causes.contains_key(*mid))
            .map(|(mid, info)| (*mid, info.identity.signing_public_key))
            .collect();

        // 尝试推进尚未授权的 Add。
        for (mid, (add, add_digest)) in &sig_verified_adds {
            if ever_authorized.contains_key(mid) {
                continue;
            }
            if !ever_authorized.contains_key(&add.inviter_membership_id) {
                continue;
            }

            let inviter_causes = removal_causes.get(&add.inviter_membership_id);
            let inviter_not_removed_before_add = match inviter_causes {
                None => true,
                Some(causes) => causes.iter().all(|cause_digest| {
                    causally_follows(*cause_digest, *add_digest, &record_deps_map)
                }),
            };

            let approved_by_survivor = approvals.iter().any(|(appr, appr_digest)| {
                if appr.target_add_digest != *add_digest
                    || appr.target_membership_id != add.membership_id
                {
                    return false;
                }
                // 批准人必须是当前存续成员且不能是被移除的邀请人自己。
                if appr.approver_membership_id == add.inviter_membership_id {
                    return false;
                }
                if let Some(pk) = surviving_approvers.get(&appr.approver_membership_id) {
                    if verify_approval_signature(appr, pk).is_ok() {
                        accepted_digests.insert(*appr_digest);
                        return true;
                    }
                }
                false
            });

            if inviter_not_removed_before_add || approved_by_survivor {
                ever_authorized.insert(
                    *mid,
                    MemberInfo {
                        membership_id: add.membership_id,
                        identity: add.subject,
                        display_name: add.display_name.clone(),
                        record_digest: *add_digest,
                    },
                );
                accepted_digests.insert(*add_digest);
                progressed = true;
            }
        }

        if !progressed {
            break;
        }
    }

    // 5. 最终有效成员 = 获授权成员 - 已被移除的入组标识；未获转正但邀请人已授权过的记录进入隔离列表。
    let removed_memberships: BTreeSet<MembershipId> = removal_causes.keys().copied().collect();
    let mut active_members = BTreeMap::new();
    for (mid, info) in &ever_authorized {
        if !removed_memberships.contains(mid) {
            active_members.insert(*mid, info.clone());
        }
    }

    if active_members.len() > MAX_GROUP_MEMBERS {
        return Err(ProtocolError::BudgetExceeded(format!(
            "当前有效成员数 {} 超过单组上限 {MAX_GROUP_MEMBERS}",
            active_members.len()
        )));
    }

    let mut quarantined_adds = BTreeMap::new();
    for (mid, (add, digest)) in &sig_verified_adds {
        if !ever_authorized.contains_key(mid)
            && ever_authorized.contains_key(&add.inviter_membership_id)
            && !removed_memberships.contains(mid)
        {
            quarantined_adds.insert(
                *mid,
                QuarantinedAdd {
                    record: (*add).clone(),
                    digest: *digest,
                },
            );
        }
    }

    // 计算因果前沿：所有已被接受、且未被其他已接受记录引用为依赖的摘要。
    let mut referenced: BTreeSet<Digest32> = BTreeSet::new();
    for d in &accepted_digests {
        if let Some(deps) = record_deps_map.get(d) {
            for dep in deps {
                referenced.insert(*dep);
            }
        }
    }
    let frontier_digests: Vec<Digest32> = accepted_digests
        .iter()
        .filter(|d| !referenced.contains(*d))
        .copied()
        .collect();

    Ok(GroupState {
        group_id,
        active_members,
        removed_memberships,
        quarantined_adds,
        frontier_digests,
    })
}

/// 校验依赖数组长度不超过安全预算。
fn check_deps_budget(deps: &[Digest32]) -> ProtocolResult<()> {
    if deps.len() > MAX_RECORD_DEPS {
        return Err(ProtocolError::BudgetExceeded(format!(
            "单条记录依赖数 {} 超过上限 {MAX_RECORD_DEPS}",
            deps.len()
        )));
    }
    Ok(())
}

/// 在有界 DAG 上检查 `later` 是否因果上晚于（直接或间接依赖）`earlier`。
fn causally_follows(
    later: Digest32,
    earlier: Digest32,
    deps_map: &BTreeMap<Digest32, Vec<Digest32>>,
) -> bool {
    let mut stack = vec![later];
    let mut visited = BTreeSet::new();
    while let Some(curr) = stack.pop() {
        if !visited.insert(curr) {
            continue;
        }
        if let Some(deps) = deps_map.get(&curr) {
            for dep in deps {
                if *dep == earlier {
                    return true;
                }
                stack.push(*dep);
            }
        }
    }
    false
}

/// 校验创世记录的版本、组 ID 派生与自签名。
fn verify_genesis(g: &MembershipGenesis) -> ProtocolResult<()> {
    if g.core.version != PROTOCOL_VERSION {
        return Err(ProtocolError::VersionIncompatible(g.core.version.clone()));
    }
    g.subject.verify_binding()?;
    if g.core.founder_signing_key != g.subject.signing_public_key {
        return Err(ProtocolError::BindingMismatch(
            "创世公钥与创始成员身份不一致".to_string(),
        ));
    }
    let derived = g.core.derive_group_id()?;
    if derived != g.group_id {
        return Err(ProtocolError::BindingMismatch(
            "group_id 与创世核心派生值不一致".to_string(),
        ));
    }
    let unsigned = UnsignedGenesis {
        op_id: g.op_id,
        group_id: g.group_id,
        membership_id: g.membership_id,
        subject: &g.subject,
        display_name: &g.display_name,
        core: &g.core,
    };
    verify_canonical(
        &g.subject.signing_public_key,
        "membership-genesis",
        "subject",
        &unsigned,
        &g.subject_signature.0,
    )?;
    Ok(())
}

/// 校验被邀请方对 `MembershipAdd` 的自签名与公钥绑定。
fn verify_add_subject_signature(r: &MembershipAdd) -> ProtocolResult<()> {
    r.subject.verify_binding()?;
    if derive_device_id(&r.subject.signing_public_key) != r.subject.device_id {
        return Err(ProtocolError::BindingMismatch(
            "被邀请设备 device_id 绑定无效".to_string(),
        ));
    }
    let unsigned = UnsignedAdd {
        op_id: r.op_id,
        group_id: r.group_id,
        membership_id: r.membership_id,
        subject: &r.subject,
        display_name: &r.display_name,
        inviter_membership_id: r.inviter_membership_id,
        deps: &r.deps,
        created_at_ms: r.created_at_ms,
    };
    verify_canonical(
        &r.subject.signing_public_key,
        "membership-add",
        "subject",
        &unsigned,
        &r.subject_signature.0,
    )?;
    Ok(())
}

/// 校验邀请方对 `MembershipAdd` 的签名。
fn verify_add_inviter_signature(r: &MembershipAdd, inviter_pk: &[u8; 32]) -> ProtocolResult<()> {
    let unsigned = UnsignedAdd {
        op_id: r.op_id,
        group_id: r.group_id,
        membership_id: r.membership_id,
        subject: &r.subject,
        display_name: &r.display_name,
        inviter_membership_id: r.inviter_membership_id,
        deps: &r.deps,
        created_at_ms: r.created_at_ms,
    };
    verify_canonical(
        inviter_pk,
        "membership-add",
        "inviter",
        &unsigned,
        &r.inviter_signature.0,
    )?;
    Ok(())
}

/// 校验存续成员的补充认可签名。
fn verify_approval_signature(r: &MembershipApproval, approver_pk: &[u8; 32]) -> ProtocolResult<()> {
    let unsigned = UnsignedApproval {
        op_id: r.op_id,
        group_id: r.group_id,
        target_add_digest: r.target_add_digest,
        target_membership_id: r.target_membership_id,
        approver_membership_id: r.approver_membership_id,
        deps: &r.deps,
        created_at_ms: r.created_at_ms,
    };
    verify_canonical(
        approver_pk,
        "membership-approval",
        "approver",
        &unsigned,
        &r.signature.0,
    )?;
    Ok(())
}

/// 校验移除记录的操作人签名。
fn verify_remove_signature(r: &MembershipRemove, actor_pk: &[u8; 32]) -> ProtocolResult<()> {
    let unsigned = UnsignedRemove {
        op_id: r.op_id,
        group_id: r.group_id,
        target_membership_id: r.target_membership_id,
        actor_membership_id: r.actor_membership_id,
        deps: &r.deps,
        created_at_ms: r.created_at_ms,
    };
    verify_canonical(
        actor_pk,
        "membership-remove",
        "actor",
        &unsigned,
        &r.signature.0,
    )?;
    Ok(())
}

/// 校验退出记录的本人签名。
fn verify_exit_signature(r: &MembershipExit, member_pk: &[u8; 32]) -> ProtocolResult<()> {
    let unsigned = UnsignedExit {
        op_id: r.op_id,
        group_id: r.group_id,
        membership_id: r.membership_id,
        deps: &r.deps,
        created_at_ms: r.created_at_ms,
    };
    verify_canonical(
        member_pk,
        "membership-exit",
        "member",
        &unsigned,
        &r.signature.0,
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn extract_mid(rec: &MembershipRecord) -> MembershipId {
        match rec {
            MembershipRecord::Genesis(g) => g.membership_id,
            MembershipRecord::Add(a) => a.membership_id,
            _ => panic!("期望 Genesis 或 Add"),
        }
    }

    #[test]
    fn peer_equality_order_independence_and_rejoin_with_new_membership_id() {
        let a = DeviceKeyMaterial::generate();
        let b = DeviceKeyMaterial::generate();
        let c = DeviceKeyMaterial::generate();

        // A 创世 -> A 邀请 B -> B 邀请 C（平等权限，不需要唯一管理设备）
        let g_a = MembershipRecord::create_genesis(&a, "Mac-A", 1_000).unwrap();
        let gid = g_a.group_id();
        let mid_a = extract_mid(&g_a);
        let d_ga = g_a.unsigned_digest().unwrap();

        let add_b =
            MembershipRecord::create_add(gid, mid_a, &a, &b, "Win-B", vec![d_ga], 2_000).unwrap();
        let mid_b = extract_mid(&add_b);
        let d_add_b = add_b.unsigned_digest().unwrap();

        let add_c1 =
            MembershipRecord::create_add(gid, mid_b, &b, &c, "Phone-C", vec![d_add_b], 3_000)
                .unwrap();
        let mid_c1 = extract_mid(&add_c1);
        let d_add_c1 = add_c1.unsigned_digest().unwrap();

        // A 删除 C 的旧入组 ID c1，同时 B 与 C 完成新一轮配对生成 c2。
        let rem_c1 =
            MembershipRecord::create_remove(gid, mid_c1, mid_a, &a, vec![d_add_c1], 4_000).unwrap();
        let add_c2 =
            MembershipRecord::create_add(gid, mid_b, &b, &c, "Phone-C", vec![d_add_b], 4_500)
                .unwrap();
        let mid_c2 = extract_mid(&add_c2);

        // 故意乱序且包含重复记录，求值结果必须完全一致：c1 失效，c2 生效！
        let shuffled = vec![
            add_c2.clone(),
            rem_c1.clone(),
            add_c1.clone(),
            add_b.clone(),
            g_a.clone(),
            rem_c1.clone(),
        ];
        let state = evaluate_group_records(&shuffled).unwrap();
        assert!(state.is_active(&mid_a));
        assert!(state.is_active(&mid_b));
        assert!(!state.is_active(&mid_c1));
        assert!(state.removed_memberships.contains(&mid_c1));
        assert!(state.is_active(&mid_c2));
    }

    #[test]
    fn concurrent_remove_quarantines_new_invite_until_survivor_approves() {
        let a = DeviceKeyMaterial::generate();
        let b = DeviceKeyMaterial::generate();
        let d = DeviceKeyMaterial::generate();

        let g_a = MembershipRecord::create_genesis(&a, "Mac-A", 1_000).unwrap();
        let gid = g_a.group_id();
        let mid_a = extract_mid(&g_a);
        let d_ga = g_a.unsigned_digest().unwrap();

        let add_b =
            MembershipRecord::create_add(gid, mid_a, &a, &b, "Win-B", vec![d_ga], 2_000).unwrap();
        let mid_b = extract_mid(&add_b);
        let d_add_b = add_b.unsigned_digest().unwrap();

        // 并发冲突：A 移除 B（deps 只看到 add_b），同时 B 邀请 D（deps 也只看到 add_b）。
        let rem_b =
            MembershipRecord::create_remove(gid, mid_b, mid_a, &a, vec![d_add_b], 3_000).unwrap();
        let add_d =
            MembershipRecord::create_add(gid, mid_b, &b, &d, "iPad-D", vec![d_add_b], 3_000)
                .unwrap();
        let mid_d = extract_mid(&add_d);

        // 尚未补充认可前：D 必须被隔离，不能进入有效成员。
        let state_before =
            evaluate_group_records(&[g_a.clone(), add_b.clone(), rem_b.clone(), add_d.clone()])
                .unwrap();
        assert!(state_before.is_active(&mid_a));
        assert!(!state_before.is_active(&mid_b));
        assert!(!state_before.is_active(&mid_d));
        assert!(state_before.quarantined_adds.contains_key(&mid_d));

        // 存续有效成员 A 审核并补充认可 D 后，D 合法转正生效。
        let MembershipRecord::Add(ref add_d_inner) = add_d else {
            unreachable!()
        };
        let appr_d = MembershipRecord::create_approval(
            gid,
            add_d_inner,
            mid_a,
            &a,
            state_before.next_deps(),
            4_000,
        )
        .unwrap();

        let state_after = evaluate_group_records(&[g_a, add_b, rem_b, add_d, appr_d]).unwrap();
        assert!(state_after.is_active(&mid_d));
        assert!(!state_after.quarantined_adds.contains_key(&mid_d));
    }

    #[test]
    fn mutual_removal_keeps_third_survivor_and_drops_both_removed() {
        let a = DeviceKeyMaterial::generate();
        let b = DeviceKeyMaterial::generate();
        let c = DeviceKeyMaterial::generate();

        let g_a = MembershipRecord::create_genesis(&a, "A", 1_000).unwrap();
        let gid = g_a.group_id();
        let mid_a = extract_mid(&g_a);
        let d_ga = g_a.unsigned_digest().unwrap();

        let add_b =
            MembershipRecord::create_add(gid, mid_a, &a, &b, "B", vec![d_ga], 2_000).unwrap();
        let mid_b = extract_mid(&add_b);
        let d_b = add_b.unsigned_digest().unwrap();

        let add_c =
            MembershipRecord::create_add(gid, mid_a, &a, &c, "C", vec![d_b], 2_500).unwrap();
        let mid_c = extract_mid(&add_c);
        let d_c = add_c.unsigned_digest().unwrap();

        // A 和 B 互相移除（都基于已看到的 add_c），两者均失效，历史已合法入组的 C 存续。
        let rem_b =
            MembershipRecord::create_remove(gid, mid_b, mid_a, &a, vec![d_c], 3_000).unwrap();
        let rem_a =
            MembershipRecord::create_remove(gid, mid_a, mid_b, &b, vec![d_c], 3_000).unwrap();

        let state = evaluate_group_records(&[g_a, add_b, add_c, rem_b, rem_a]).unwrap();
        assert!(!state.is_active(&mid_a));
        assert!(!state.is_active(&mid_b));
        assert!(state.is_active(&mid_c));
    }
}
