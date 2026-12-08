// SPDX-License-Identifier: GPL-3.0-only（引用 circomlib；見 zk/README.md）
pragma circom 2.1.6;

include "circomlib/circuits/poseidon.circom";
include "circomlib/circuits/bitify.circom";

// 一棵 512 格的 Poseidon Merkle 樹：16 元 → 16 元 → 2 元
template Root512() {
    signal input leaf[512];
    signal output root;
    component l1[32];
    for (var g = 0; g < 32; g++) {
        l1[g] = Poseidon(16);
        for (var i = 0; i < 16; i++) l1[g].inputs[i] <== leaf[g * 16 + i];
    }
    component l2[2];
    for (var g = 0; g < 2; g++) {
        l2[g] = Poseidon(16);
        for (var i = 0; i < 16; i++) l2[g].inputs[i] <== l1[g * 16 + i].out;
    }
    component top = Poseidon(2);
    top.inputs[0] <== l2[0].out;
    top.inputs[1] <== l2[1].out;
    root <== top.out;
}

// 敘述：兩份已承諾的設計（rootBefore、rootAfter）只在「變更單允許的格子」上不同。
// 私密：每一格的承諾值（元件內容的加鹽雜湊）。公開：兩個根、允許遮罩（4 × 128 bit）。
template EcoScope() {
    signal input rootBefore;
    signal input rootAfter;
    signal input allowed[4];
    signal input before[512];
    signal input after[512];

    component bits[4];
    for (var w = 0; w < 4; w++) {
        bits[w] = Num2Bits(128);
        bits[w].in <== allowed[w];
    }

    component rb = Root512();
    component ra = Root512();
    for (var i = 0; i < 512; i++) {
        rb.leaf[i] <== before[i];
        ra.leaf[i] <== after[i];
        // 不在允許清單的格子，前後必須相同
        (before[i] - after[i]) * (1 - bits[i \ 128].out[i % 128]) === 0;
    }
    rootBefore === rb.root;
    rootAfter === ra.root;
}

component main {public [rootBefore, rootAfter, allowed]} = EcoScope();
