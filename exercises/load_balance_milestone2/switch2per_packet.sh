simple_switch_CLI --thrift-port 9090 <<'EOF'
table_clear ecmp_group
table_add ecmp_group set_ecmp_select_pp 10.0.2.2/32 => 0 2
table_dump ecmp_group
EOF