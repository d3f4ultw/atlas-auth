BEGIN { FS = "\t"; srand(20260922) }

function sort_copy(source, count, target, i, j, value) {
  for (i = 1; i <= count; i++) target[i] = source[i]
  for (i = 2; i <= count; i++) {
    value = target[i]
    j = i - 1
    while (j >= 1 && target[j] > value) {
      target[j + 1] = target[j]
      j--
    }
    target[j + 1] = value
  }
}

function quantile(sorted, count, fraction, position, lower, upper) {
  if (count == 1) return sorted[1]
  position = (count - 1) * fraction + 1
  lower = int(position)
  upper = lower + 1
  if (upper > count) return sorted[count]
  return sorted[lower] + (sorted[upper] - sorted[lower]) * (position - lower)
}

function median_of(values, count, sorted) {
  sort_copy(values, count, sorted)
  if (count % 2) return sorted[(count + 1) / 2]
  return (sorted[count / 2] + sorted[count / 2 + 1]) / 2
}

{
  if ($3 == "existing") existing[++existing_count] = $5 + 0
  else if ($3 == "new") fresh[++fresh_count] = $5 + 0
}

END {
  sort_copy(existing, existing_count, sorted_existing)
  sort_copy(fresh, fresh_count, sorted_fresh)

  existing_mean = 0
  fresh_mean = 0
  existing_min = sorted_existing[1]
  fresh_min = sorted_fresh[1]
  existing_max = sorted_existing[existing_count]
  fresh_max = sorted_fresh[fresh_count]
  for (i = 1; i <= existing_count; i++) existing_mean += existing[i]
  for (i = 1; i <= fresh_count; i++) fresh_mean += fresh[i]
  existing_mean /= existing_count
  fresh_mean /= fresh_count

  existing_variance = 0
  fresh_variance = 0
  for (i = 1; i <= existing_count; i++) existing_variance += (existing[i] - existing_mean) ^ 2
  for (i = 1; i <= fresh_count; i++) fresh_variance += (fresh[i] - fresh_mean) ^ 2
  if (existing_count > 1) existing_variance /= (existing_count - 1)
  if (fresh_count > 1) fresh_variance /= (fresh_count - 1)

  existing_median = quantile(sorted_existing, existing_count, 0.5)
  fresh_median = quantile(sorted_fresh, fresh_count, 0.5)
  existing_p05 = quantile(sorted_existing, existing_count, 0.05)
  existing_p95 = quantile(sorted_existing, existing_count, 0.95)
  fresh_p05 = quantile(sorted_fresh, fresh_count, 0.05)
  fresh_p95 = quantile(sorted_fresh, fresh_count, 0.95)

  difference = fresh_median - existing_median
  threshold = (fresh_median + existing_median) / 2
  higher_group = difference > 0 ? "new" : difference < 0 ? "existing" : "tie"
  accuracy = 0.5
  if (higher_group != "tie") {
    correct = 0
    for (i = 1; i <= existing_count; i++) {
      predicted = existing[i] >= threshold ? higher_group : (higher_group == "new" ? "existing" : "new")
      if (predicted == "existing") correct++
    }
    for (i = 1; i <= fresh_count; i++) {
      predicted = fresh[i] >= threshold ? higher_group : (higher_group == "new" ? "existing" : "new")
      if (predicted == "new") correct++
    }
    accuracy = correct / (existing_count + fresh_count)
  }

  pairwise = 0.5
  if (higher_group != "tie") {
    wins = 0
    for (i = 1; i <= existing_count; i++) {
      for (j = 1; j <= fresh_count; j++) {
        order_difference = higher_group == "new" ? fresh[j] - existing[i] : existing[i] - fresh[j]
        wins += order_difference > 0 ? 1 : order_difference == 0 ? 0.5 : 0
      }
    }
    pairwise = wins / (existing_count * fresh_count)
  }

  central_union = max(existing_p95, fresh_p95) - min(existing_p05, fresh_p05)
  central_intersection = min(existing_p95, fresh_p95) - max(existing_p05, fresh_p05)
  if (central_intersection < 0) central_intersection = 0
  central_overlap = central_union == 0 ? 100 : central_intersection / central_union * 100

  full_union = max(existing_max, fresh_max) - min(existing_min, fresh_min)
  full_intersection = min(existing_max, fresh_max) - max(existing_min, fresh_min)
  if (full_intersection < 0) full_intersection = 0
  full_overlap = full_union == 0 ? 100 : full_intersection / full_union * 100

  for (iteration = 1; iteration <= 5000; iteration++) {
    for (i = 1; i <= existing_count; i++) draw_existing[i] = existing[int(rand() * existing_count) + 1]
    for (i = 1; i <= fresh_count; i++) draw_fresh[i] = fresh[int(rand() * fresh_count) + 1]
    boot_difference[iteration] = median_of(draw_fresh, fresh_count, sorted_draw_fresh) \
      - median_of(draw_existing, existing_count, sorted_draw_existing)
  }
  sort_copy(boot_difference, 5000, sorted_boot)
  ci_lower = quantile(sorted_boot, 5000, 0.025)
  ci_upper = quantile(sorted_boot, 5000, 0.975)

  expand = ((ci_lower > 50 || ci_upper < -50) && accuracy >= 0.75 && pairwise >= 0.80) ? 1 : 0

  printf "E\t%d\t%.3f\t%.3f\t%.3f\t%.3f\t%.3f\t%.3f\t%.3f\n", \
    existing_count, existing_min, existing_median, existing_mean, \
    quantile(sorted_existing, existing_count, 0.90), quantile(sorted_existing, existing_count, 0.95), \
    existing_max, sqrt(existing_variance)
  printf "N\t%d\t%.3f\t%.3f\t%.3f\t%.3f\t%.3f\t%.3f\t%.3f\n", \
    fresh_count, fresh_min, fresh_median, fresh_mean, \
    quantile(sorted_fresh, fresh_count, 0.90), quantile(sorted_fresh, fresh_count, 0.95), \
    fresh_max, sqrt(fresh_variance)
  printf "C\t%.3f\t%.3f\t%.3f\t%.3f\t%.3f\t%.4f\t%.4f\t%.3f\t%.3f\t%d\n", \
    difference, abs(difference), existing_median == 0 ? 0 : difference / existing_median * 100, \
    central_overlap, full_overlap, accuracy, pairwise, ci_lower, ci_upper, expand
}

function min(a, b) { return a < b ? a : b }
function max(a, b) { return a > b ? a : b }
function abs(a) { return a < 0 ? -a : a }
