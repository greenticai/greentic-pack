use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use assert_cmd::Command;
use greentic_types::flow_resolve::read_flow_resolve;
use greentic_types::flow_resolve::{FlowResolveV1, write_flow_resolve};
use tempfile::TempDir;

fn write_stub_wasm(path: &Path) {
    const STUB: &[u8] = &[0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    fs::write(path, STUB).expect("write stub wasm");
}

#[test]
fn update_creates_missing_sidecar() {
    let temp = TempDir::new().expect("temp dir");
    let pack_dir = temp.path();

    fs::create_dir_all(pack_dir.join("components")).unwrap();
    write_stub_wasm(&pack_dir.join("components/demo.wasm"));
    fs::create_dir_all(pack_dir.join("flows")).unwrap();
    fs::write(
        pack_dir.join("flows/main.ygtc"),
        r#"id: main
type: messaging
start: call
nodes:
  call:
    component.exec:
      component: dev.demo
      operation: handle_message
      input:
        text: "hi"
    routing:
      - out: true
"#,
    )
    .unwrap();

    fs::write(
        pack_dir.join("pack.yaml"),
        r#"pack_id: dev.local.sidecar
version: 0.1.0
kind: application
publisher: Test
components: []
flows: []
"#,
    )
    .unwrap();

    Command::new(assert_cmd::cargo::cargo_bin!("greentic-pack"))
        .current_dir(pack_dir)
        .args([
            "update",
            "--in",
            pack_dir.to_str().unwrap(),
            "--log",
            "warn",
        ])
        .assert()
        .success();

    let sidecar_path = pack_dir.join("flows/main.ygtc.resolve.json");
    assert!(sidecar_path.exists(), "sidecar should be created");
    let doc = read_flow_resolve(&sidecar_path).expect("read sidecar");
    assert!(doc.nodes.is_empty(), "new sidecar should start empty");
}

#[test]
fn build_fails_when_nodes_unmapped() {
    let temp = TempDir::new().expect("temp dir");
    let pack_dir = temp.path();

    let component_dir = pack_dir.join("components");
    fs::create_dir_all(&component_dir).unwrap();
    write_stub_wasm(&component_dir.join("demo.component.wasm"));
    fs::write(
        component_dir.join("component.json"),
        r#"{
            "id": "dev.demo",
            "version": "0.1.0",
            "supports": ["messaging"],
            "world": "greentic:component/component@0.5.0",
            "profiles": { "default": "stateless", "supported": ["stateless"] },
            "capabilities": { "wasi": {}, "host": {} },
            "operations": [ { "name": "handle_message", "input_schema": {}, "output_schema": {} } ],
            "resources": {}
        }"#,
    )
    .unwrap();

    fs::create_dir_all(pack_dir.join("flows")).unwrap();
    fs::write(
        pack_dir.join("flows/main.ygtc"),
        r#"id: main
type: messaging
start: call
nodes:
  call:
    component.exec:
      component: dev.demo
      operation: handle_message
      input:
        text: "hi"
    routing:
      - out: true
"#,
    )
    .unwrap();

    // Write an empty sidecar (no node mappings) so build must fail.
    let sidecar_path = pack_dir.join("flows/main.ygtc.resolve.json");
    let empty = FlowResolveV1 {
        schema_version: 1,
        flow: "flows/main.ygtc".into(),
        nodes: BTreeMap::new(),
    };
    write_flow_resolve(&sidecar_path, &empty).expect("write empty sidecar");

    fs::write(
        pack_dir.join("pack.yaml"),
        r#"pack_id: dev.local.unmapped
version: 0.1.0
kind: application
publisher: Test
components:
  - id: "dev.demo"
    version: "0.1.0"
    world: "greentic:component/component@0.5.0"
    supports: ["messaging"]
    profiles:
      default: "stateless"
      supported: ["stateless"]
    capabilities:
      wasi: {}
      host: {}
    operations:
      - name: "handle_message"
        input_schema: {}
        output_schema: {}
    wasm: "components/demo.component.wasm"
flows:
  - id: main
    file: flows/main.ygtc
    tags: [default]
    entrypoints: [main]
"#,
    )
    .unwrap();

    let output = Command::new(assert_cmd::cargo::cargo_bin!("greentic-pack"))
        .current_dir(pack_dir)
        .args([
            "build",
            "--in",
            pack_dir.to_str().unwrap(),
            "--allow-pack-schema",
            "--no-update",
            "--gtpack-out",
            pack_dir.join("dist/pack.gtpack").to_str().unwrap(),
            "--log",
            "warn",
        ])
        .output()
        .expect("run packc build");

    assert!(
        !output.status.success(),
        "build should fail when resolve sidecar lacks node mappings"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("missing resolve summary entries")
            || stderr.contains("resolve summary")
            || stderr.contains("requires a resolve sidecar"),
        "expected actionable error, got stderr={}",
        stderr
    );
}

#[test]
fn build_allows_runtime_builtin_dw_agent_without_resolve_mapping() {
    let temp = TempDir::new().expect("temp dir");
    let pack_dir = temp.path();

    fs::create_dir_all(pack_dir.join("flows")).unwrap();
    fs::write(
        pack_dir.join("flows/agent.ygtc"),
        r#"id: agent
schema_version: 2
type: messaging
start: ask
nodes:
  ask:
    dw.agent.tx-network-assistant:
      input:
        mapping: '{"user_text":"{{in.text}}"}'
    routing: reply
"#,
    )
    .unwrap();

    fs::write(
        pack_dir.join("pack.yaml"),
        r#"pack_id: dev.local.agent
version: 0.1.0
kind: application
publisher: Test
components: []
flows:
  - id: agent
    file: flows/agent.ygtc
    tags: [messaging]
"#,
    )
    .unwrap();

    let output = Command::new(assert_cmd::cargo::cargo_bin!("greentic-pack"))
        .current_dir(pack_dir)
        .args([
            "build",
            "--in",
            pack_dir.to_str().unwrap(),
            "--allow-pack-schema",
            "--no-update",
            "--gtpack-out",
            pack_dir.join("dist/agent.gtpack").to_str().unwrap(),
            "--log",
            "warn",
        ])
        .output()
        .expect("run packc build");

    assert!(
        output.status.success(),
        "dw.agent builtin should not require component resolve mappings:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn build_allows_native_foreach_without_a_component_resolve_mapping() {
    let temp = TempDir::new().unwrap();
    let root = temp.path();
    fs::create_dir_all(root.join("flows")).unwrap();
    fs::write(
        root.join("flows/solution.ygtc"),
        r#"id: solution
schema_version: 2
type: messaging
start: read_all
nodes:
  read_all:
    sorla.list_all:
      target: cpq
      operation: list_solution_lines
      input: {}
    routing:
      - to: products
  products:
    flow.foreach:
      flow_id: price
      items: "{{in.items}}"
      continue_on_error: true
    routing: out
"#,
    )
    .unwrap();
    fs::write(
        root.join("flows/price.ygtc"),
        r#"id: price
schema_version: 2
type: messaging
start: reply
nodes:
  reply:
    emit.response:
      product_id: "{{in.product_id}}"
    routing: out
"#,
    )
    .unwrap();
    fs::write(
        root.join("pack.yaml"),
        r#"pack_id: dev.local.foreach
version: 0.1.0
kind: application
publisher: Test
components: []
flows:
  - id: solution
    file: flows/solution.ygtc
    tags: [messaging]
  - id: price
    file: flows/price.ygtc
    tags: [internal]
"#,
    )
    .unwrap();
    let output = Command::new(assert_cmd::cargo::cargo_bin!("greentic-pack"))
        .current_dir(root)
        .args([
            "build",
            "--in",
            root.to_str().unwrap(),
            "--allow-pack-schema",
            "--no-update",
            "--manifest",
            root.join("dist/manifest.cbor").to_str().unwrap(),
            "--gtpack-out",
            root.join("dist/solution.gtpack").to_str().unwrap(),
            "--log",
            "warn",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "native iteration must not demand a WASM component: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(root.join("dist/solution.gtpack").is_file());
    let manifest =
        greentic_types::decode_pack_manifest(&fs::read(root.join("dist/manifest.cbor")).unwrap())
            .unwrap();
    let flow = manifest
        .flows
        .iter()
        .find(|flow| flow.id.as_str() == "solution")
        .unwrap();
    let node = flow
        .flow
        .nodes
        .iter()
        .find(|(id, _)| id.as_str() == "read_all")
        .unwrap()
        .1;
    assert_eq!(node.component.id.as_str(), "sorla.list_all");
    assert_eq!(node.input.mapping["target"], "cpq");
}
