NR > 1 {
    total += $2
    if ($2 > 0 && $3 == 0) {
        print "Uncovered", $1
        missed += $2
    }
}
END {
    printf "%d of %d statements covered\n", total - missed, total
    exit (total == 0 || missed != 0)
}
