//! Run with cargo test --release --lib jwt_benchmark -- --ignored --nocapture
use super::*;
use std::hint::black_box;

struct Active;
#[async_trait]
impl Introspector for Active {
    async fn is_active(&self, _: &str) -> Result<bool, IntrospectError> {
        Ok(true)
    }
}

const WARMUP: usize = 20;
const SAMPLES: usize = 31;
const BATCH: usize = 100;

fn measure(name: &str, input_bytes: u64, mut run: impl FnMut()) {
    for _ in 0..WARMUP {
        run();
    }
    let mut times = [0u128; SAMPLES];
    for time in &mut times {
        let start = Instant::now();
        for _ in 0..BATCH {
            run();
        }
        *time = start.elapsed().as_nanos() / BATCH as u128;
    }
    times.sort_unstable();
    let ns = times[SAMPLES / 2];
    let stats = allocation_counter::measure(run);
    println!(
        "{name}: {ns} ns, {} ops/s, {} allocs, {} bytes, {} peak",
        1_000_000_000 / ns,
        stats.count_total,
        stats.bytes_total,
        stats.bytes_max + input_bytes
    );
}

#[test]
#[ignore = "release JWT microbenchmark"]
fn jwt_benchmark() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let mut minimal = claims();
    for key in ["srh_blocked_commands", "srh_key_prefix", "nbf"] {
        minimal.as_object_mut().unwrap().remove(key);
    }
    let mut heavy = claims();
    heavy["groups"] = json!(
        (0..64)
            .map(|n| format!("department-{n}"))
            .collect::<Vec<_>>()
    );
    heavy["metadata"] = json!({"description":"x".repeat(2048)});
    let mut captured: Value = serde_json::from_str(include_str!(
        "../../../../tests/fixtures/keycloak/access_token.json"
    ))
    .unwrap();
    let now = jsonwebtoken::get_current_timestamp();
    captured["iat"] = json!(now);
    captured["exp"] = json!(now + 300);
    let mut wrong = minimal.clone();
    wrong["aud"] = json!("elsewhere");
    for (name, payload) in [
        ("minimal", minimal.clone()),
        ("heavy", heavy),
        ("wrong", wrong),
        ("cached", minimal),
        ("okta", okta_claims()),
        ("keycloak-captured", captured),
    ] {
        let mut verifier = if name == "okta" {
            configured_auth(okta_config(), JwtAlgorithm::Rs256)
        } else {
            auth(JwtAlgorithm::Rs256)
        };
        let authorize = |claims| {
            let grant = verifier
                .profile
                .authorize(&VerifiedJoseHeader { typ: Some("JWT") }, claims)?;
            identity(grant, &verifier.config.role_prefix, &verifier.pools)
        };
        // Prepare owned inputs outside the timed region.
        let mut inputs = std::iter::repeat_with(|| payload.clone())
            .take(WARMUP + SAMPLES * BATCH)
            .collect::<Vec<_>>();
        // Count the input as live at entry. Its allocations are excluded from
        // allocation totals, but freeing it lowers the live-byte counter.
        let mut input = None;
        let live = allocation_counter::measure(|| input = Some(payload.clone())).bytes_current;
        inputs.push(input.unwrap());
        measure(&format!("{name}/profile"), live.try_into().unwrap(), || {
            assert_eq!(
                black_box(authorize(inputs.pop().unwrap())).is_ok(),
                name != "wrong"
            );
        });
        if name == "cached" {
            verifier.introspector = Some(Arc::new(Active));
        }
        let bearer = token(&payload, Algorithm::RS256);
        measure(&format!("{name}/full"), 0, || {
            let result = runtime.block_on(verifier.validate(black_box(&bearer)));
            assert_eq!(black_box(result).is_ok(), name != "wrong");
        });
    }
}
