package com.smtpproxy.management.web;

import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;

/**
 * The sort part of the list paging contract (Phase 9c); quarantine-service has an identical copy, so
 * both services behave the same. Only allow-listed fields can be sorted on, anything else is a
 * 400 (not a 500 from the repository), and every sort ends with the id as a tie-breaker so pages
 * never overlap or skip rows when the sort values are equal.
 */
public final class SortAllowList {

    private final Map<String, String> fields;   // API name -> entity property
    private final Sort defaultSort;
    private final String tieBreaker;

    /**
     * @param fields      API field name to entity property
     * @param defaultSort used when the request has no {@code sort}; entity property names
     * @param tieBreaker  the unique entity property appended last
     */
    public SortAllowList(Map<String, String> fields, Sort defaultSort, String tieBreaker) {
        this.fields = new LinkedHashMap<>(fields);
        this.defaultSort = defaultSort;
        this.tieBreaker = tieBreaker;
    }

    /** The request's page and size with a checked sort, or the default sort. */
    public Pageable apply(Pageable requested) {
        Sort sort;
        if (requested.getSort().isUnsorted()) {
            sort = defaultSort;
        } else {
            List<Sort.Order> orders = new ArrayList<>();
            for (Sort.Order o : requested.getSort()) {
                String property = fields.get(o.getProperty());
                if (property == null) {
                    throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
                            "Cannot sort by '" + o.getProperty() + "'; sortable fields: "
                                    + String.join(", ", new TreeSet<>(fields.keySet())));
                }
                orders.add(o.withProperty(property));
            }
            sort = Sort.by(orders);
        }
        if (sort.getOrderFor(tieBreaker) == null) {
            Sort.Direction last = Sort.Direction.ASC;
            for (Sort.Order o : sort) last = o.getDirection();
            sort = sort.and(Sort.by(last, tieBreaker));
        }
        return PageRequest.of(requested.getPageNumber(), requested.getPageSize(), sort);
    }
}
