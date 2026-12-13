import XCTest
@testable import ZClipNative

/// 纯内存快捷键注册器替身，模拟占用冲突、注销失败与句柄生命周期。
private final class MemoryHotKeyRegistrar {
    var activeHandles: [Int: (spec: ShortcutSpec, id: UInt32)] = [:]
    var blockedSpecs: Set<ShortcutSpec> = []
    var failNextUnregister = false
    private var nextHandle = 1

    /// 注册快捷键；命中占用集合或与现有句柄冲突时返回 nil。
    func register(spec: ShortcutSpec, id: UInt32) -> Int? {
        if blockedSpecs.contains(spec) { return nil }
        if activeHandles.values.contains(where: { $0.spec == spec }) { return nil }
        let handle = nextHandle
        nextHandle += 1
        activeHandles[handle] = (spec, id)
        return handle
    }

    /// 注销快捷键，支持注入注销失败场景。
    func unregister(_ handle: Int) -> Bool {
        if failNextUnregister {
            failNextUnregister = false
            return false
        }
        return activeHandles.removeValue(forKey: handle) != nil
    }
}

/// 验证 macOS 快捷键 prepare/commit/rollback 事务、默认兜底及失败恢复，不注册真实系统热键。
final class ShortcutCoordinatorTests: XCTestCase {
    /// 首次无显式快捷键时按默认 ⌘⇧V 注册，补齐 false 字段不触发自冲突。
    func testInitialDefaultAndNormalizedUnchangedShortcut() throws {
        let registrar = MemoryHotKeyRegistrar()
        let coordinator = ShortcutCoordinator<Int>(
            register: registrar.register,
            unregister: registrar.unregister
        )
        try coordinator.applyIfNeeded(nil)
        XCTAssertEqual(coordinator.activeSpec, .macOSDefault)
        XCTAssertEqual(registrar.activeHandles.count, 1)
        let activeID = try XCTUnwrap(coordinator.activeID)
        XCTAssertTrue(coordinator.matchesActive(hotKeyID: activeID))

        // 提交等价但携带显式 false 修饰键的相同快捷键：识别为无变更，不重复注册也不自冲突。
        let ticket = try coordinator.prepare([
            "key": "V", "meta": true, "shift": true, "ctrl": false, "alt": false,
        ])
        XCTAssertEqual(registrar.activeHandles.count, 1)
        try coordinator.commit(ticket)
        XCTAssertEqual(coordinator.activeSpec, .macOSDefault)
        XCTAssertEqual(registrar.activeHandles.count, 1)
    }

    /// 首次无显式快捷键且尚未 apply 时直接 prepare/rollback 与 prepare/commit。
    func testFirstTimePrepareRollbackAndCommitWithoutInitialShortcut() throws {
        let registrar = MemoryHotKeyRegistrar()
        let coordinator = ShortcutCoordinator<Int>(
            register: registrar.register,
            unregister: registrar.unregister
        )
        XCTAssertNil(coordinator.activeSpec)

        let rolled = try coordinator.prepare(["key": "k", "meta": true, "shift": true])
        XCTAssertTrue(coordinator.hasPending)
        XCTAssertNil(coordinator.activeSpec)
        // 未提交的临时组合不得被当作已提交快捷键响应。
        let pendingID = try XCTUnwrap(registrar.activeHandles.values.first?.id)
        XCTAssertFalse(coordinator.matchesActive(hotKeyID: pendingID))

        // 保存失败触发 rollback：彻底释放临时组合，无热键残留。
        coordinator.rollback(rolled)
        XCTAssertFalse(coordinator.hasPending)
        XCTAssertTrue(registrar.activeHandles.isEmpty)
        XCTAssertNil(coordinator.activeSpec)

        // 再次准备并提交：正式生效并可响应热键事件。
        let committed = try coordinator.prepare(["key": "k", "meta": true, "shift": true])
        try coordinator.commit(committed)
        XCTAssertEqual(coordinator.activeSpec?.key, "k")
        let activeID = try XCTUnwrap(coordinator.activeID)
        XCTAssertTrue(coordinator.matchesActive(hotKeyID: activeID))
    }

    /// 目标组合被占用时 prepare 失败，旧组合保持注册且仍可响应。
    func testConflictKeepsPreviousShortcutActive() throws {
        let registrar = MemoryHotKeyRegistrar()
        let coordinator = ShortcutCoordinator<Int>(
            register: registrar.register,
            unregister: registrar.unregister
        )
        try coordinator.applyIfNeeded(nil)
        let originalID = try XCTUnwrap(coordinator.activeID)

        let conflict = try ShortcutSpec.parse(["key": "j", "meta": true, "alt": true])
        registrar.blockedSpecs.insert(conflict)
        XCTAssertThrowsError(try coordinator.prepare(["key": "j", "meta": true, "alt": true])) { error in
            XCTAssertEqual(error as? ShortcutFailure, .conflict)
        }
        XCTAssertEqual(coordinator.activeSpec, .macOSDefault)
        XCTAssertTrue(coordinator.matchesActive(hotKeyID: originalID))
        XCTAssertEqual(registrar.activeHandles.count, 1)
    }

    /// 保存失败 rollback 与旧热键注销失败均保留旧组合且不残留新组合。
    func testRollbackAndCommitFailurePreserveOldShortcut() throws {
        let registrar = MemoryHotKeyRegistrar()
        let coordinator = ShortcutCoordinator<Int>(
            register: registrar.register,
            unregister: registrar.unregister
        )
        try coordinator.applyIfNeeded(["key": "v", "meta": true, "shift": true])
        let oldID = try XCTUnwrap(coordinator.activeID)

        // prepare 期间旧组合仍活跃，新组合不会误触发，且 applyIfNeeded 跳过。
        let t1 = try coordinator.prepare(["key": "k", "meta": true, "alt": true])
        XCTAssertEqual(registrar.activeHandles.count, 2)
        XCTAssertTrue(coordinator.matchesActive(hotKeyID: oldID))
        try coordinator.applyIfNeeded(["key": "m", "ctrl": true])
        XCTAssertEqual(registrar.activeHandles.count, 2)

        // 保存失败触发 rollback：仅注销新组合，旧组合继续有效。
        coordinator.rollback(t1)
        XCTAssertEqual(registrar.activeHandles.count, 1)
        XCTAssertEqual(coordinator.activeSpec, .macOSDefault)
        XCTAssertTrue(coordinator.matchesActive(hotKeyID: oldID))

        // commit 注销旧组合失败：自动注销新组合并保留旧组合。
        let t2 = try coordinator.prepare(["key": "k", "meta": true, "alt": true])
        registrar.failNextUnregister = true
        XCTAssertThrowsError(try coordinator.commit(t2)) { error in
            XCTAssertEqual(error as? ShortcutFailure, .unregisterFailed)
        }
        XCTAssertEqual(registrar.activeHandles.count, 1)
        XCTAssertEqual(coordinator.activeSpec, .macOSDefault)
        XCTAssertTrue(coordinator.matchesActive(hotKeyID: oldID))

        // shutdown 注销全部句柄。
        _ = try coordinator.prepare(["key": "u", "ctrl": true, "shift": true])
        XCTAssertEqual(registrar.activeHandles.count, 2)
        coordinator.shutdown()
        XCTAssertTrue(registrar.activeHandles.isEmpty)
        XCTAssertNil(coordinator.activeSpec)
    }

    /// 非法快捷键（无主修饰键或非字母数字）拒绝解析。
    func testRejectsInvalidShortcuts() {
        XCTAssertThrowsError(try ShortcutSpec.parse(["key": "v", "shift": true])) { error in
            XCTAssertEqual(error as? ShortcutFailure, .invalid)
        }
        XCTAssertThrowsError(try ShortcutSpec.parse(["key": "?", "meta": true])) { error in
            XCTAssertEqual(error as? ShortcutFailure, .invalid)
        }
    }
}
