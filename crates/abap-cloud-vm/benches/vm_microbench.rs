//! Reproducible native micro-benchmark suite for `abap-cloud-vm`.
//!
//! Run all benchmarks:
//!   cargo bench -p abap-cloud-vm --bench vm_microbench
//!
//! Run a single benchmark (also usable with `hyperfine`):
//!   cargo bench -p abap-cloud-vm --bench vm_microbench -- --filter arith_loop --iters 50

use std::collections::HashMap;
use std::env;
use std::hint::black_box;
use std::time::{Duration, Instant};

use abap_cloud_hir::{SourceFileInput, lower_workspace};
use abap_cloud_vm::{HARD_MAX_FUEL, JsonKeyMode, RuntimeContext, Vm, VmConfig, compile_workspace};

struct BenchSpec {
    name: &'static str,
    class_name: &'static str,
    source: &'static str,
}

const BENCHMARKS: &[BenchSpec] = &[
    BenchSpec {
        name: "arith_loop",
        class_name: "ZCL_BENCH_ARITH",
        source: include_str!("fixtures/arith_loop.abap"),
    },
    BenchSpec {
        name: "string_templates",
        class_name: "ZCL_BENCH_TEMPLATES",
        source: include_str!("fixtures/string_templates.abap"),
    },
    BenchSpec {
        name: "loop_hashed_lookup",
        class_name: "ZCL_BENCH_HASHED",
        source: include_str!("fixtures/loop_hashed_lookup.abap"),
    },
    BenchSpec {
        name: "reduce_value_for",
        class_name: "ZCL_BENCH_COMPREHENSION",
        source: include_str!("fixtures/reduce_value_for.abap"),
    },
];

fn main() {
    let args: Vec<String> = env::args().collect();
    let mut filter: Option<String> = None;
    let mut warmup: usize = 5;
    let mut iters: usize = 30;
    let mut json_out = false;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--filter" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    filter = Some(v.clone());
                }
            }
            "--warmup" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    warmup = v.parse().unwrap_or(warmup);
                }
            }
            "--iters" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    iters = v.parse().unwrap_or(iters);
                }
            }
            "--json" => json_out = true,
            "--bench" => {}
            other if !other.starts_with('-') && filter.is_none() => {
                filter = Some(other.to_string());
            }
            _ => {}
        }
        i += 1;
    }

    let ctx = RuntimeContext {
        seed_dmo: false,
        ..RuntimeContext::default()
    };
    let cfg = VmConfig {
        max_fuel: HARD_MAX_FUEL,
        ..VmConfig::default()
    };
    let empty_params: HashMap<String, serde_json::Value> = HashMap::new();

    if !json_out {
        println!(
            "{:<22} {:>10} {:>10} {:>10} {:>10} {:>10} {:>14}",
            "benchmark", "median_ms", "mean_ms", "min_ms", "p95_ms", "fuel", "result"
        );
        println!("{}", "-".repeat(92));
    }

    let mut json_rows = Vec::new();

    for spec in BENCHMARKS {
        if let Some(f) = &filter
            && !spec.name.contains(f.as_str())
        {
            continue;
        }

        let ws = lower_workspace(&[SourceFileInput {
            name: format!("{}.abap", spec.name),
            content: spec.source.to_string(),
        }]);
        assert!(
            !ws.has_errors(),
            "benchmark `{}` failed to lower: {:?}",
            spec.name,
            ws.diagnostics
        );
        let prog = compile_workspace(&ws);

        // Warmup & capture deterministic result
        let mut expected_ret = None;
        let mut fuel_used = 0u64;
        for _ in 0..warmup.max(1) {
            let mut vm = Vm::with_context(&prog, cfg.clone(), &ctx);
            let res = vm.invoke_script_method(
                spec.class_name,
                "RUN",
                &empty_params,
                JsonKeyMode::default(),
            );
            assert!(
                res.ok && res.runtime_error.is_none(),
                "benchmark `{}` runtime error: {:?}",
                spec.name,
                res.runtime_error
            );
            fuel_used = res.fuel_used;
            if let Some(prev) = &expected_ret {
                assert_eq!(prev, &res.returning, "non-deterministic result");
            } else {
                expected_ret = Some(res.returning);
            }
        }

        let mut samples: Vec<Duration> = Vec::with_capacity(iters);
        for _ in 0..iters {
            let t0 = Instant::now();
            let mut vm = Vm::with_context(&prog, cfg.clone(), &ctx);
            let res = vm.invoke_script_method(
                spec.class_name,
                "RUN",
                &empty_params,
                JsonKeyMode::default(),
            );
            let elapsed = t0.elapsed();
            assert!(
                res.ok,
                "benchmark `{}` failed: {:?}",
                spec.name, res.runtime_error
            );
            black_box(res.returning);
            samples.push(elapsed);
        }

        samples.sort();
        let median_ms = samples[samples.len() / 2].as_secs_f64() * 1_000.0;
        let mean_ms = samples
            .iter()
            .map(|d| d.as_secs_f64() * 1_000.0)
            .sum::<f64>()
            / (samples.len() as f64);
        let min_ms = samples[0].as_secs_f64() * 1_000.0;
        let p95_idx = ((samples.len() as f64) * 0.95).floor() as usize;
        let p95_ms = samples[p95_idx.min(samples.len() - 1)].as_secs_f64() * 1_000.0;
        let ret_str = expected_ret
            .as_ref()
            .and_then(|o| o.as_ref())
            .map(ToString::to_string)
            .unwrap_or_default();

        if json_out {
            json_rows.push(serde_json::json!({
                "name": spec.name,
                "medianMs": median_ms,
                "meanMs": mean_ms,
                "minMs": min_ms,
                "p95Ms": p95_ms,
                "fuelUsed": fuel_used,
                "result": ret_str,
                "iters": iters,
            }));
        } else {
            println!(
                "{:<22} {:>10.3} {:>10.3} {:>10.3} {:>10.3} {:>10} {:>14}",
                spec.name, median_ms, mean_ms, min_ms, p95_ms, fuel_used, ret_str
            );
        }
    }

    if json_out {
        println!("{}", serde_json::to_string_pretty(&json_rows).unwrap());
    }
}
